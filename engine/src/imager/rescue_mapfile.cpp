#include "imager/rescue_mapfile.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <limits>
#include <sstream>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

#include "recovery/path_util.h"

namespace byteback {

namespace {

char statusChar(RescueMap::Status s) { return static_cast<char>(s); }

size_t statusIndex(RescueMap::Status s) {
    switch (s) {
    case RescueMap::Status::NonTried:   return 0;
    case RescueMap::Status::NonTrimmed: return 1;
    case RescueMap::Status::NonScraped: return 2;
    case RescueMap::Status::BadSector:  return 3;
    case RescueMap::Status::Finished:   return 4;
    }
    return 0;
}

bool statusFromChar(char c, RescueMap::Status& out) {
    switch (c) {
    case '?': out = RescueMap::Status::NonTried; return true;
    case '*': out = RescueMap::Status::NonTrimmed; return true;
    case '/': out = RescueMap::Status::NonScraped; return true;
    case '-': out = RescueMap::Status::BadSector; return true;
    case '+': out = RescueMap::Status::Finished; return true;
    default: return false;
    }
}

// Strict hex parse: no sign, no overflow, at least one digit after 0x.
bool parseHex(const std::string& tok, uint64_t& out) {
    if (tok.size() < 3 || tok[0] != '0' || (tok[1] != 'x' && tok[1] != 'X')) return false;
    uint64_t v = 0;
    for (size_t i = 2; i < tok.size(); ++i) {
        const char c = tok[i];
        uint32_t d = 0;
        if (c >= '0' && c <= '9') d = static_cast<uint32_t>(c - '0');
        else if (c >= 'a' && c <= 'f') d = static_cast<uint32_t>(c - 'a') + 10;
        else if (c >= 'A' && c <= 'F') d = static_cast<uint32_t>(c - 'A') + 10;
        else return false;
        if (v > (UINT64_MAX - d) / 16) return false;
        v = v * 16 + d;
    }
    out = v;
    return true;
}

bool parseUint32Dec(const std::string& tok, uint32_t& out) {
    if (tok.empty()) return false;
    uint64_t v = 0;
    for (unsigned char c : tok) {
        if (!std::isdigit(c)) return false;
        const uint64_t d = static_cast<uint64_t>(c - '0');
        v = v * 10 + d;
        if (v > std::numeric_limits<uint32_t>::max()) return false;
    }
    out = static_cast<uint32_t>(v);
    return true;
}

bool atomicReplaceFile(const std::filesystem::path& tmpPath, const std::filesystem::path& dstPath) {
#ifdef _WIN32
    if (MoveFileExW(tmpPath.c_str(), dstPath.c_str(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        return true;
    }
#endif
    std::error_code ec;
    std::filesystem::rename(tmpPath, dstPath, ec);
    if (ec) {
        std::filesystem::remove(dstPath, ec);
        ec.clear();
        std::filesystem::rename(tmpPath, dstPath, ec);
    }
    return !ec;
}

} // namespace

RescueMap::RescueMap(uint64_t domainSize) : domainSize_(domainSize) {
    if (domainSize > 0) {
        entries_.emplace(0, Entry{domainSize, Status::NonTried});
        statusBytes_[statusIndex(Status::NonTried)] = domainSize;
        rangesDirty_ = true;
    }
}

void RescueMap::setRange(uint64_t pos, uint64_t size, Status status) {
    if (size == 0 || domainSize_ == 0 || pos >= domainSize_) return;
    if (size > domainSize_ - pos) size = domainSize_ - pos;
    const uint64_t end = pos + size; // exclusive, clamped to domain

    // Locate the first entry whose end > pos in O(log R).
    auto it = entries_.upper_bound(pos);
    if (it != entries_.begin()) {
        auto prev = std::prev(it);
        if (prev->first + prev->second.size > pos) {
            it = prev;
        }
    }

    // Fast no-op check: entire [pos, end) is already covered by a single entry of the same status.
    if (it != entries_.end() && it->first <= pos && it->first + it->second.size >= end &&
        it->second.status == status) {
        return;
    }

    // Strip or split every entry overlapping [pos, end).
    while (it != entries_.end() && it->first < end) {
        const uint64_t rPos = it->first;
        const uint64_t rSize = it->second.size;
        const Status rStatus = it->second.status;
        const uint64_t rEnd = rPos + rSize;
        const size_t rIdx = statusIndex(rStatus);

        if (rPos < pos && rEnd > end) {
            // Existing entry strictly encloses [pos, end): keep left in-place and insert right tail.
            it->second.size = pos - rPos;
            statusBytes_[rIdx] -= (rEnd - pos);
            entries_.emplace_hint(std::next(it), end, Entry{rEnd - end, rStatus});
            statusBytes_[rIdx] += (rEnd - end);
            break;
        } else if (rPos < pos) {
            // Left partial overlap: trim tail to pos.
            it->second.size = pos - rPos;
            statusBytes_[rIdx] -= (rEnd - pos);
            ++it;
        } else if (rEnd > end) {
            // Right partial overlap: replace start with end.
            statusBytes_[rIdx] -= rSize;
            auto nextIt = entries_.erase(it);
            entries_.emplace_hint(nextIt, end, Entry{rEnd - end, rStatus});
            statusBytes_[rIdx] += (rEnd - end);
            break;
        } else {
            // Fully enclosed by [pos, end): erase.
            statusBytes_[rIdx] -= rSize;
            it = entries_.erase(it);
        }
    }

    // Insert [pos, end) and coalesce with identical-status adjacent neighbours in O(log R).
    auto inserted = entries_.emplace(pos, Entry{size, status}).first;
    statusBytes_[statusIndex(status)] += size;

    if (inserted != entries_.begin()) {
        auto left = std::prev(inserted);
        if (left->second.status == status && left->first + left->second.size == inserted->first) {
            left->second.size += inserted->second.size;
            entries_.erase(inserted);
            inserted = left;
        }
    }
    auto right = std::next(inserted);
    if (right != entries_.end()) {
        if (right->second.status == status && inserted->first + inserted->second.size == right->first) {
            inserted->second.size += right->second.size;
            entries_.erase(right);
        }
    }
    rangesDirty_ = true;
}

bool RescueMap::firstRangeWith(Status status, Range& out) const {
    if (statusBytes_[statusIndex(status)] == 0) return false;
    for (const auto& kv : entries_) {
        if (kv.second.status == status) {
            out = {kv.first, kv.second.size, kv.second.status};
            return true;
        }
    }
    return false;
}

bool RescueMap::nextRangeWith(Status status, uint64_t fromPos, Range& out) const {
    if (entries_.empty() || statusBytes_[statusIndex(status)] == 0) return false;
    auto it = entries_.upper_bound(fromPos);
    if (it != entries_.begin()) {
        auto prev = std::prev(it);
        if (prev->first + prev->second.size > fromPos) {
            it = prev;
        }
    }
    for (; it != entries_.end(); ++it) {
        if (it->second.status == status) {
            out = {it->first, it->second.size, it->second.status};
            return true;
        }
    }
    return false;
}

bool RescueMap::prevRangeWith(Status status, uint64_t beforePos, Range& out) const {
    if (beforePos == 0 || entries_.empty() || statusBytes_[statusIndex(status)] == 0) return false;
    auto it = entries_.lower_bound(beforePos);
    while (it != entries_.begin()) {
        --it;
        if (it->second.status == status) {
            out = {it->first, it->second.size, it->second.status};
            return true;
        }
    }
    return false;
}

bool RescueMap::statusAt(uint64_t pos, Status& out) const {
    if (pos >= domainSize_ || entries_.empty()) return false;
    auto it = entries_.upper_bound(pos);
    if (it == entries_.begin()) return false;
    --it;
    if (pos - it->first >= it->second.size) return false;
    out = it->second.status;
    return true;
}

void RescueMap::materializeRanges() const {
    cachedRanges_.clear();
    cachedRanges_.reserve(entries_.size());
    for (const auto& kv : entries_) {
        cachedRanges_.push_back({kv.first, kv.second.size, kv.second.status});
    }
    rangesDirty_ = false;
}

const std::vector<RescueMap::Range>& RescueMap::ranges() const {
    if (rangesDirty_) materializeRanges();
    return cachedRanges_;
}

uint64_t RescueMap::bytesWith(Status status) const {
    return statusBytes_[statusIndex(status)];
}

void RescueMap::setCurrentState(uint64_t pos, Status status, uint32_t pass) {
    currentPos_ = pos;
    currentStatus_ = status;
    currentPass_ = pass;
}

std::string RescueMap::serialize() const {
    return serialize(currentPos_, currentStatus_, currentPass_);
}

std::string RescueMap::serialize(uint64_t currentPos, int currentPass) const {
    const uint32_t pass = currentPass < 0 ? 0u : static_cast<uint32_t>(currentPass);
    return serialize(currentPos, currentStatus_, pass);
}

std::string RescueMap::serialize(uint64_t currentPos, Status currentStatus, uint32_t currentPass) const {
    std::ostringstream out;
    out << "# Mapfile. Created by Byteback\n";
    out << "# current_pos  current_status  current_pass\n";
    char line[96];
    std::snprintf(line, sizeof(line), "0x%llX     %c               %u",
                  static_cast<unsigned long long>(currentPos),
                  statusChar(currentStatus),
                  static_cast<unsigned>(currentPass));
    out << line << "\n";
    out << "#      pos        size  status\n";
    for (const auto& kv : entries_) {
        std::snprintf(line, sizeof(line), "0x%llX  0x%llX  %c",
                      static_cast<unsigned long long>(kv.first),
                      static_cast<unsigned long long>(kv.second.size),
                      statusChar(kv.second.status));
        out << line << "\n";
    }
    return out.str();
}

bool RescueMap::parse(const std::string& text, RescueMap& out, std::string* error) {
    std::vector<Range> ranges;
    std::istringstream in(text);
    std::string line;
    uint64_t prevEnd = 0;
    bool any = false;
    uint64_t parsedPos = 0;
    Status parsedStatus = Status::NonTried;
    uint32_t parsedPass = 1;
    bool hasStatusLine = false;

    auto fail = [&](const std::string& what) {
        if (error) *error = what;
        return false;
    };
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        if (line[0] == '#') continue;

        std::istringstream row(line);
        std::string posTok, sizeTok, statusTok, extra;
        if (!(row >> posTok >> sizeTok >> statusTok)) {
            return fail("mapfile row needs pos size status");
        }
        if (row >> extra) {
            return fail("trailing garbage on mapfile row");
        }
        uint64_t pos = 0, size = 0;
        if (!parseHex(posTok, pos)) {
            return fail("bad hex on mapfile row");
        }
        if (!parseHex(sizeTok, size)) {
            // The current-position header line ("0xPOS  status  pass") is a
            // valid part of the format, not a domain row: exactly 3 tokens,
            // the second a status char, the third a decimal pass number.
            Status scratch{};
            uint32_t passVal = 0;
            const bool isStatusLine =
                !hasStatusLine && !any &&
                sizeTok.size() == 1 && statusFromChar(sizeTok[0], scratch) &&
                parseUint32Dec(statusTok, passVal);
            if (!isStatusLine) {
                return fail("bad hex on mapfile row");
            }
            parsedPos = pos;
            parsedStatus = scratch;
            parsedPass = passVal;
            hasStatusLine = true;
            continue;
        }
        if (size == 0) return fail("zero-size range");
        if (size > UINT64_MAX - pos) return fail("range end overflow");
        Status st{};
        if (statusTok.size() != 1 || !statusFromChar(statusTok[0], st)) {
            return fail("unknown status");
        }
        if (any && pos < prevEnd) {
            return fail("overlap or unordered ranges");
        }
        prevEnd = pos + size;
        ranges.push_back({pos, size, st});
        any = true;
    }
    if (!any) return fail("no ranges");

    // Merge adjacent equal-status rows (valid in ddrescue output) into balanced map.
    std::map<uint64_t, Entry> parsedEntries;
    std::array<uint64_t, 5> parsedBytes{};
    uint64_t domEnd = 0;
    for (const Range& r : ranges) {
        if (!parsedEntries.empty()) {
            auto last = std::prev(parsedEntries.end());
            if (last->second.status == r.status && last->first + last->second.size == r.pos) {
                last->second.size += r.size;
                parsedBytes[statusIndex(r.status)] += r.size;
                domEnd = std::max<uint64_t>(domEnd, r.pos + r.size);
                continue;
            }
        }
        parsedEntries.emplace_hint(parsedEntries.end(), r.pos, Entry{r.size, r.status});
        parsedBytes[statusIndex(r.status)] += r.size;
        domEnd = std::max<uint64_t>(domEnd, r.pos + r.size);
    }

    out.entries_ = std::move(parsedEntries);
    out.statusBytes_ = parsedBytes;
    out.domainSize_ = domEnd;
    out.currentPos_ = hasStatusLine ? parsedPos : 0u;
    out.currentStatus_ = hasStatusLine ? parsedStatus : Status::NonTried;
    out.currentPass_ = hasStatusLine ? parsedPass : 1u;
    out.cachedRanges_.clear();
    out.rangesDirty_ = true;
    return true;
}

bool RescueMap::saveAtomic(const std::string& path) const {
    return saveAtomic(path, currentPos_, currentStatus_, currentPass_);
}

bool RescueMap::saveAtomic(const std::string& path, uint64_t currentPos, int currentPass) const {
    const uint32_t pass = currentPass < 0 ? 0u : static_cast<uint32_t>(currentPass);
    return saveAtomic(path, currentPos, currentStatus_, pass);
}

bool RescueMap::saveAtomic(const std::string& path, uint64_t currentPos,
                           Status currentStatus, uint32_t currentPass) const {
    const std::string tmpPath = path + ".tmp";
    {
        std::ofstream out(utf8Path(tmpPath), std::ios::binary | std::ios::trunc);
        if (!out.is_open()) return false;
        out << serialize(currentPos, currentStatus, currentPass);
        out.flush();
        if (!out.good()) return false;
    }
    return atomicReplaceFile(utf8Path(tmpPath), utf8Path(path));
}

bool RescueMap::load(const std::string& path, RescueMap& out) {
    std::ifstream in(utf8Path(path), std::ios::binary);
    if (!in.is_open()) return false;
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    return parse(text, out);
}

} // namespace byteback
