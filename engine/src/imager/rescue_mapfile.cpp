#include "imager/rescue_mapfile.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <sstream>

#ifdef _WIN32
#include <io.h>
#else
#include <unistd.h>
#endif

#include "recovery/path_util.h"

namespace byteback {

namespace {

char statusChar(RescueMap::Status s) { return static_cast<char>(s); }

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

} // namespace

RescueMap::RescueMap(uint64_t domainSize) : domainSize_(domainSize) {
    if (domainSize > 0) {
        ranges_.push_back({0, domainSize, Status::NonTried});
    }
}

void RescueMap::setRange(uint64_t pos, uint64_t size, Status status) {
    if (size == 0 || domainSize_ == 0 || pos >= domainSize_) return;
    if (size > domainSize_ - pos) size = domainSize_ - pos;
    const uint64_t end = pos + size; // exclusive, clamped to domain

    std::vector<Range> next;
    next.reserve(ranges_.size() + 2);
    for (const Range& r : ranges_) {
        const uint64_t rEnd = r.pos + r.size;
        if (rEnd <= pos || r.pos >= end) {
            next.push_back(r);
            continue;
        }
        // Overlapping: keep the head and tail fragments outside [pos,end).
        if (r.pos < pos) next.push_back({r.pos, pos - r.pos, r.status});
        if (rEnd > end) next.push_back({end, rEnd - end, r.status});
    }
    // Insert the new range and merge equal-status neighbours.
    next.push_back({pos, size, status});
    std::sort(next.begin(), next.end(), [](const Range& a, const Range& b) { return a.pos < b.pos; });

    ranges_.clear();
    for (const Range& r : next) {
        if (!ranges_.empty() && ranges_.back().status == r.status &&
            ranges_.back().pos + ranges_.back().size == r.pos) {
            ranges_.back().size += r.size;
        } else {
            ranges_.push_back(r);
        }
    }
}

bool RescueMap::firstRangeWith(Status status, Range& out) const {
    for (const Range& r : ranges_) {
        if (r.status == status) {
            out = r;
            return true;
        }
    }
    return false;
}

bool RescueMap::statusAt(uint64_t pos, Status& out) const {
    if (pos >= domainSize_) return false;
    auto it = std::upper_bound(ranges_.begin(), ranges_.end(), pos,
                               [](uint64_t p, const Range& r) { return p < r.pos; });
    if (it == ranges_.begin()) return false;
    --it;
    if (pos >= it->pos + it->size) return false;
    out = it->status;
    return true;
}

uint64_t RescueMap::bytesWith(Status status) const {
    uint64_t total = 0;
    for (const Range& r : ranges_) {
        if (r.status == status) total += r.size;
    }
    return total;
}

std::string RescueMap::serialize(uint64_t currentPos, int currentPass) const {
    std::ostringstream out;
    out << "# Mapfile. Created by Byteback\n";
    out << "# current_pos  current_status  current_pass\n";
    char line[96];
    std::snprintf(line, sizeof(line), "0x%llX     ?               %d",
                  static_cast<unsigned long long>(currentPos), currentPass);
    out << line << "\n";
    out << "#      pos        size  status\n";
    for (const Range& r : ranges_) {
        std::snprintf(line, sizeof(line), "0x%llX  0x%llX  %c",
                      static_cast<unsigned long long>(r.pos),
                      static_cast<unsigned long long>(r.size),
                      statusChar(r.status));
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
            bool isStatusLine = false;
            Status scratch{};
            if (sizeTok.size() == 1 && statusFromChar(sizeTok[0], scratch)) {
                isStatusLine = !statusTok.empty() &&
                    std::all_of(statusTok.begin(), statusTok.end(),
                                [](unsigned char c) { return std::isdigit(c) != 0; });
            }
            if (!isStatusLine) {
                return fail("bad hex on mapfile row");
            }
            continue;
        }
        if (size == 0) return fail("zero-size range");
        if (size > UINT64_MAX - pos) return fail("range end overflow");
        Status st{};
        if (statusTok.size() != 1 || !statusFromChar(statusTok[0], st)) {
            return fail("unknown status");
        }
        // The header status line "0x.... ?  N" would parse as a valid row;
        // it is not one: it carries only ONE hex. It never reaches here
        // because it lacks the size column — handled by the field count.
        if (any && pos < prevEnd) {
            return fail("overlap or unordered ranges");
        }
        prevEnd = pos + size;
        ranges.push_back({pos, size, st});
        any = true;
    }
    if (!any) return fail("no ranges");

    // Merge adjacent equal-status rows (valid in ddrescue output).
    out.ranges_.clear();
    for (const Range& r : ranges) {
        if (!out.ranges_.empty() && out.ranges_.back().status == r.status &&
            out.ranges_.back().pos + out.ranges_.back().size == r.pos) {
            out.ranges_.back().size += r.size;
        } else {
            out.ranges_.push_back(r);
        }
    }
    uint64_t domEnd = 0;
    for (const Range& r : out.ranges_) domEnd = std::max(domEnd, r.pos + r.size);
    out.domainSize_ = domEnd;
    return true;
}

bool RescueMap::saveAtomic(const std::string& path, uint64_t currentPos, int currentPass) const {
    const std::string tmpPath = path + ".tmp";
    {
        std::ofstream out(utf8Path(tmpPath), std::ios::binary | std::ios::trunc);
        if (!out.is_open()) return false;
        out << serialize(currentPos, currentPass);
        out.flush();
        if (!out.good()) return false;
    }
    std::error_code ec;
    std::filesystem::rename(utf8Path(tmpPath), utf8Path(path), ec);
    if (ec) {
        // rename over an existing file fails on some Windows filesystems.
        std::filesystem::remove(utf8Path(path), ec);
        ec.clear();
        std::filesystem::rename(utf8Path(tmpPath), utf8Path(path), ec);
    }
    return !ec;
}

bool RescueMap::load(const std::string& path, RescueMap& out) {
    std::ifstream in(utf8Path(path), std::ios::binary);
    if (!in.is_open()) return false;
    const std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    return parse(text, out);
}

} // namespace byteback
