#include "forensic/sqlite_forensics.h"
#include "recovery/path_util.h"
#include "../../third_party/sqlite3.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <set>

namespace byteback {
namespace forensic {
namespace {

uint16_t rdBe16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

uint32_t rdBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

// SQLite Huffman-like big-endian base-128 varint (1..9 bytes).
bool readSqliteVarint(const uint8_t* data, size_t len, size_t& pos, uint64_t& valOut) {
    valOut = 0;
    for (int i = 0; i < 9; ++i) {
        if (pos >= len) return false;
        const uint8_t b = data[pos++];
        if (i == 8) {
            valOut = (valOut << 8) | b;
            return true;
        }
        valOut = (valOut << 7) | (b & 0x7Fu);
        if ((b & 0x80u) == 0) return true;
    }
    return true;
}

size_t serialTypeSize(uint64_t st) {
    switch (st) {
    case 0: return 0;
    case 1: return 1;
    case 2: return 2;
    case 3: return 3;
    case 4: return 4;
    case 5: return 6;
    case 6: return 8;
    case 7: return 8;
    case 8: return 0;
    case 9: return 0;
    case 10: case 11: return 0;
    default:
        return static_cast<size_t>((st >= 12) ? ((st - 12) / 2) : 0);
    }
}

bool isPrintableUtf8(const uint8_t* p, size_t n) {
    if (n == 0) return false;
    size_t good = 0;
    for (size_t i = 0; i < n; ++i) {
        const uint8_t c = p[i];
        if (c == 0) return false;
        if (c >= 0x20 && c < 0x7F) {
            ++good;
        } else if (c == '\t' || c == '\n' || c == '\r') {
            ++good;
        } else if (c >= 0xC2 && c <= 0xF4) {
            // Valid UTF-8 multibyte lead byte check
            size_t extra = (c < 0xE0) ? 1 : (c < 0xF0 ? 2 : 3);
            if (i + extra >= n) return false;
            for (size_t k = 1; k <= extra; ++k) {
                if ((p[i + k] & 0xC0u) != 0x80u) return false;
            }
            good += 1 + extra;
            i += extra;
        } else {
            return false;
        }
    }
    return good * 4 >= n * 3;
}

// Try to parse a SQLite record header + payload at `buf[0..len)`.
bool tryParseSqliteRecord(const uint8_t* buf, size_t len, std::vector<std::string>& fieldsOut) {
    if (!buf || len < 4) return false;
    size_t pos = 0;
    uint64_t hdrSize = 0;
    if (!readSqliteVarint(buf, len, pos, hdrSize)) return false;
    if (hdrSize < 2 || hdrSize > len || hdrSize > 1024u) return false;

    std::vector<uint64_t> serialTypes;
    while (pos < hdrSize) {
        uint64_t st = 0;
        if (!readSqliteVarint(buf, static_cast<size_t>(hdrSize), pos, st)) return false;
        if (st == 10 || st == 11 || st > 65536u) return false;
        serialTypes.push_back(st);
        if (serialTypes.size() > 64u) return false;
    }
    if (pos != hdrSize || serialTypes.empty()) return false;

    size_t bodyPos = static_cast<size_t>(hdrSize);
    std::vector<std::string> fields;
    bool hasText = false;
    for (uint64_t st : serialTypes) {
        const size_t sz = serialTypeSize(st);
        if (sz > len - bodyPos) return false;
        if (st >= 13 && (st & 1u) == 1u) {
            // UTF-8 text column
            if (sz >= 3 && isPrintableUtf8(buf + bodyPos, sz)) {
                fields.emplace_back(reinterpret_cast<const char*>(buf + bodyPos), sz);
                hasText = true;
            }
        } else if (st >= 1 && st <= 6) {
            int64_t v = (buf[bodyPos] & 0x80u) ? -1 : 0;
            for (size_t k = 0; k < sz; ++k) {
                v = (v << 8) | buf[bodyPos + k];
            }
            fields.push_back(std::to_string(v));
        }
        bodyPos += sz;
    }
    if (!hasText) return false;
    fieldsOut = std::move(fields);
    return true;
}

// Extract printable UTF-8 text runs (>= 6 bytes) as fallback inside slack/freeblock regions.
void extractPrintableRuns(const uint8_t* buf, size_t len, std::vector<std::string>& out) {
    size_t i = 0;
    while (i < len) {
        size_t start = i;
        while (i < len && ((buf[i] >= 0x20 && buf[i] < 0x7F) || buf[i] >= 0xC2)) {
            if (buf[i] >= 0xC2) {
                size_t extra = (buf[i] < 0xE0) ? 1 : (buf[i] < 0xF0 ? 2 : 3);
                if (i + extra >= len) break;
                bool ok = true;
                for (size_t k = 1; k <= extra; ++k) {
                    if ((buf[i + k] & 0xC0u) != 0x80u) { ok = false; break; }
                }
                if (!ok) break;
                i += 1 + extra;
            } else {
                ++i;
            }
        }
        const size_t runLen = i - start;
        if (runLen >= 6 && runLen <= 1024) {
            size_t alnum = 0;
            for (size_t k = start; k < i; ++k) {
                if (std::isalnum(static_cast<unsigned char>(buf[k])) || buf[k] >= 0xC2) ++alnum;
            }
            if (alnum >= 4) {
                out.emplace_back(reinterpret_cast<const char*>(buf + start), runLen);
            }
        }
        if (i == start) ++i;
    }
}

void scanSlackRegion(const uint8_t* region, size_t len, uint32_t pageNo, uint32_t baseOff,
                     const char* sourceTag, std::vector<SqliteCarvedRecord>& out,
                     std::set<std::string>& seen, size_t maxRecords) {
    if (!region || len < 4 || out.size() >= maxRecords) return;

    bool foundStructured = false;
    for (size_t off = 0; off + 4 <= len && out.size() < maxRecords; ++off) {
        std::vector<std::string> fields;
        // Skip optional 2-varint cell prefix (payloadSize + rowid) or try direct record header.
        if (tryParseSqliteRecord(region + off, len - off, fields)) {
            std::string sig;
            for (const auto& f : fields) { sig += f; sig.push_back('|'); }
            if (seen.insert(sig).second) {
                SqliteCarvedRecord rec;
                rec.source = sourceTag;
                rec.pageNumber = pageNo;
                rec.offsetInPage = baseOff + static_cast<uint32_t>(off);
                rec.fields = std::move(fields);
                out.push_back(std::move(rec));
                foundStructured = true;
            }
            off += 3;
        }
    }
    if (!foundStructured && out.size() < maxRecords) {
        std::vector<std::string> runs;
        extractPrintableRuns(region, len, runs);
        for (auto& r : runs) {
            if (out.size() >= maxRecords) break;
            if (seen.insert(r).second) {
                SqliteCarvedRecord rec;
                rec.source = sourceTag;
                rec.pageNumber = pageNo;
                rec.offsetInPage = baseOff;
                rec.fields.push_back(std::move(r));
                out.push_back(std::move(rec));
            }
        }
    }
}

void scanLeafTablePage(const uint8_t* page, size_t pageSize, uint32_t pageNo,
                       const char* tagPrefix, std::vector<SqliteCarvedRecord>& out,
                       std::set<std::string>& seen, size_t maxRecords) {
    const size_t hdrOff = (pageNo == 1u) ? 100u : 0u;
    if (hdrOff + 8u > pageSize) return;
    if (page[hdrOff] != 0x0Du) return; // Table B-Tree Leaf Page

    const uint16_t firstFreeblock = rdBe16(page + hdrOff + 1);
    const uint16_t cellCount = rdBe16(page + hdrOff + 3);
    size_t cellContentStart = rdBe16(page + hdrOff + 5);
    if (cellContentStart == 0) cellContentStart = 65536u;
    if (cellContentStart > pageSize) cellContentStart = pageSize;

    // 1. Walk freeblock chain (explicitly deleted cells inside active leaf pages!)
    uint16_t fb = firstFreeblock;
    int guard = 0;
    while (fb != 0 && fb + 4u <= pageSize && guard++ < 512 && out.size() < maxRecords) {
        const uint16_t nextFb = rdBe16(page + fb);
        const uint16_t fbSize = rdBe16(page + fb + 2);
        if (fbSize >= 6u && static_cast<size_t>(fb) + fbSize <= pageSize) {
            scanSlackRegion(page + fb + 4u, fbSize - 4u, pageNo, fb + 4u,
                            tagPrefix ? tagPrefix : "freeblock", out, seen, maxRecords);
        }
        if (nextFb <= fb) break;
        fb = nextFb;
    }

    // 2. Scan unallocated space between cell-pointer array and cell content area
    const size_t ptrEnd = hdrOff + 8u + static_cast<size_t>(cellCount) * 2u;
    if (ptrEnd < cellContentStart && cellContentStart <= pageSize) {
        const size_t unallocLen = cellContentStart - ptrEnd;
        bool nonZero = false;
        for (size_t i = 0; i < unallocLen; ++i) {
            if (page[ptrEnd + i] != 0) { nonZero = true; break; }
        }
        if (nonZero) {
            scanSlackRegion(page + ptrEnd, unallocLen, pageNo, static_cast<uint32_t>(ptrEnd),
                            tagPrefix ? tagPrefix : "unallocated", out, seen, maxRecords);
        }
    }
}

std::string jsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20u) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                out += buf;
            } else {
                out.push_back(static_cast<char>(c));
            }
            break;
        }
    }
    return out;
}

bool tableExists(sqlite3* db, const char* name) {
    sqlite3_stmt* st = nullptr;
    const char* sql = "SELECT 1 FROM sqlite_master WHERE type='table' AND name=? LIMIT 1;";
    if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT);
    const bool found = (sqlite3_step(st) == SQLITE_ROW);
    sqlite3_finalize(st);
    return found;
}

std::string colStr(sqlite3_stmt* st, int col) {
    const unsigned char* t = sqlite3_column_text(st, col);
    return t ? reinterpret_cast<const char*>(t) : std::string();
}

} // namespace

std::vector<SqliteCarvedRecord> carveSqliteDeletedRecords(const std::string& dbPath,
                                                          size_t maxRecords) {
    std::vector<SqliteCarvedRecord> out;
    std::set<std::string> seen;

    std::ifstream f(utf8Path(dbPath), std::ios::binary);
    if (!f.is_open()) return out;

    uint8_t hdr[100]{};
    f.read(reinterpret_cast<char*>(hdr), sizeof(hdr));
    if (f.gcount() < 100 || std::memcmp(hdr, "SQLite format 3\0", 16) != 0) return out;

    size_t pageSize = rdBe16(hdr + 16);
    if (pageSize == 1u) pageSize = 65536u;
    if (pageSize < 512u || pageSize > 65536u || (pageSize & (pageSize - 1u)) != 0) return out;

    const uint32_t firstFreelistTrunk = rdBe32(hdr + 32);
    const uint32_t freelistCount = rdBe32(hdr + 36);

    f.seekg(0, std::ios::end);
    const uint64_t fileSize = static_cast<uint64_t>(f.tellg());
    const uint32_t totalPages = static_cast<uint32_t>(
        std::min<uint64_t>(fileSize / pageSize, 65536u));

    std::set<uint32_t> freelistPages;
    if (firstFreelistTrunk >= 1u && firstFreelistTrunk <= totalPages && freelistCount > 0) {
        std::vector<uint8_t> trunk(pageSize);
        uint32_t curTrunk = firstFreelistTrunk;
        int guard = 0;
        while (curTrunk >= 1u && curTrunk <= totalPages && guard++ < 512) {
            freelistPages.insert(curTrunk);
            f.seekg(static_cast<std::streamoff>(static_cast<uint64_t>(curTrunk - 1u) * pageSize), std::ios::beg);
            f.read(reinterpret_cast<char*>(trunk.data()), static_cast<std::streamsize>(pageSize));
            if (static_cast<size_t>(f.gcount()) != pageSize) break;
            const uint32_t nextTrunk = rdBe32(trunk.data());
            const uint32_t leafCnt = rdBe32(trunk.data() + 4);
            const uint32_t maxLeaves = static_cast<uint32_t>((pageSize - 8u) / 4u);
            for (uint32_t i = 0; i < std::min<uint32_t>(leafCnt, maxLeaves); ++i) {
                const uint32_t lp = rdBe32(trunk.data() + 8u + i * 4u);
                if (lp >= 1u && lp <= totalPages) freelistPages.insert(lp);
            }
            if (nextTrunk == curTrunk) break;
            curTrunk = nextTrunk;
        }
    }

    std::vector<uint8_t> page(pageSize);
    for (uint32_t p = 1u; p <= totalPages && out.size() < maxRecords; ++p) {
        f.seekg(static_cast<std::streamoff>(static_cast<uint64_t>(p - 1u) * pageSize), std::ios::beg);
        f.read(reinterpret_cast<char*>(page.data()), static_cast<std::streamsize>(pageSize));
        if (static_cast<size_t>(f.gcount()) != pageSize) break;

        if (freelistPages.count(p)) {
            scanSlackRegion(page.data(), pageSize, p, 0, "freelist", out, seen, maxRecords);
        } else {
            scanLeafTablePage(page.data(), pageSize, p, nullptr, out, seen, maxRecords);
        }
    }

    // Companion Write-Ahead Log ("<dbPath>-wal")
    const std::string walPath = dbPath + "-wal";
    std::ifstream wf(utf8Path(walPath), std::ios::binary);
    if (wf.is_open()) {
        uint8_t whdr[32]{};
        wf.read(reinterpret_cast<char*>(whdr), sizeof(whdr));
        const uint32_t wmagic = rdBe32(whdr);
        const uint32_t wPageSize = rdBe32(whdr + 8);
        if (wf.gcount() == 32 &&
            (wmagic == 0x377F0682u || wmagic == 0x377F0683u) &&
            wPageSize >= 512u && wPageSize <= 65536u) {
            std::vector<uint8_t> wpage(wPageSize);
            uint8_t fhdr[24]{};
            for (uint32_t frame = 0; frame < 4096u && out.size() < maxRecords; ++frame) {
                wf.read(reinterpret_cast<char*>(fhdr), sizeof(fhdr));
                if (wf.gcount() != 24) break;
                wf.read(reinterpret_cast<char*>(wpage.data()), static_cast<std::streamsize>(wPageSize));
                if (static_cast<size_t>(wf.gcount()) != wPageSize) break;
                const uint32_t pgno = rdBe32(fhdr);
                if (wpage[0] == 0x0Du) {
                    // Scan both active cells and slack inside WAL frame (historical pre-delete pages!)
                    scanSlackRegion(wpage.data() + 8u, wPageSize - 8u, pgno, 8u, "wal", out, seen, maxRecords);
                }
            }
        }
    }

    return out;
}

bool extractMobileArtifacts(const std::string& dbPath, MobileArtifactSummary& out, std::string& errOut) {
    out = MobileArtifactSummary{};
    if (dbPath.empty()) {
        errOut = "empty database path";
        return false;
    }

    sqlite3* db = nullptr;
    if (sqlite3_open_v2(dbPath.c_str(), &db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
        errOut = db ? sqlite3_errmsg(db) : "cannot open SQLite database";
        if (db) sqlite3_close(db);
        return false;
    }

    std::string liveJson = "[";
    bool firstLive = true;
    auto pushItem = [&](const std::string& obj) {
        if (!firstLive) liveJson += ",";
        firstLive = false;
        liveJson += obj;
        ++out.liveCount;
    };

    if (tableExists(db, "message") && tableExists(db, "handle")) {
        out.kind = "ios_sms";
        sqlite3_stmt* st = nullptr;
        const char* sql =
            "SELECT COALESCE(h.id,''), COALESCE(m.text,''), COALESCE(m.date,0), COALESCE(m.is_from_me,0) "
            "FROM message m LEFT JOIN handle h ON m.handle_id = h.ROWID LIMIT 5000;";
        if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) == SQLITE_OK) {
            while (sqlite3_step(st) == SQLITE_ROW) {
                pushItem("{\"type\":\"sms\",\"contact\":\"" + jsonEscape(colStr(st, 0)) +
                         "\",\"text\":\"" + jsonEscape(colStr(st, 1)) +
                         "\",\"timestamp\":" + std::to_string(sqlite3_column_int64(st, 2)) +
                         ",\"outgoing\":" + (sqlite3_column_int(st, 3) ? "true" : "false") + "}");
            }
            sqlite3_finalize(st);
        }
    } else if (tableExists(db, "ABPerson")) {
        out.kind = "ios_contacts";
        sqlite3_stmt* st = nullptr;
        const char* sql =
            "SELECT COALESCE(p.First,''), COALESCE(p.Last,''), COALESCE(mv.value,'') "
            "FROM ABPerson p LEFT JOIN ABMultiValue mv ON mv.record_id = p.ROWID LIMIT 5000;";
        if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) == SQLITE_OK) {
            while (sqlite3_step(st) == SQLITE_ROW) {
                pushItem("{\"type\":\"contact\",\"first\":\"" + jsonEscape(colStr(st, 0)) +
                         "\",\"last\":\"" + jsonEscape(colStr(st, 1)) +
                         "\",\"value\":\"" + jsonEscape(colStr(st, 2)) + "\"}");
            }
            sqlite3_finalize(st);
        }
    } else if (tableExists(db, "ZCALLRECORD")) {
        out.kind = "ios_calls";
        sqlite3_stmt* st = nullptr;
        const char* sql =
            "SELECT COALESCE(ZADDRESS,''), COALESCE(ZDURATION,0), COALESCE(ZDATE,0), COALESCE(ZANSWERED,0) "
            "FROM ZCALLRECORD LIMIT 5000;";
        if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) == SQLITE_OK) {
            while (sqlite3_step(st) == SQLITE_ROW) {
                pushItem("{\"type\":\"call\",\"address\":\"" + jsonEscape(colStr(st, 0)) +
                         "\",\"duration\":" + std::to_string(sqlite3_column_double(st, 1)) +
                         ",\"timestamp\":" + std::to_string(sqlite3_column_double(st, 2)) +
                         ",\"answered\":" + (sqlite3_column_int(st, 3) ? "true" : "false") + "}");
            }
            sqlite3_finalize(st);
        }
    } else if (tableExists(db, "ZWAMESSAGE")) {
        out.kind = "whatsapp_ios";
        sqlite3_stmt* st = nullptr;
        const char* sql =
            "SELECT COALESCE(ZFROMJID,''), COALESCE(ZTEXT,''), COALESCE(ZMESSAGEDATE,0) "
            "FROM ZWAMESSAGE LIMIT 5000;";
        if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) == SQLITE_OK) {
            while (sqlite3_step(st) == SQLITE_ROW) {
                pushItem("{\"type\":\"whatsapp\",\"contact\":\"" + jsonEscape(colStr(st, 0)) +
                         "\",\"text\":\"" + jsonEscape(colStr(st, 1)) +
                         "\",\"timestamp\":" + std::to_string(sqlite3_column_double(st, 2)) + "}");
            }
            sqlite3_finalize(st);
        }
    } else if (tableExists(db, "messages")) {
        out.kind = "whatsapp_android";
        sqlite3_stmt* st = nullptr;
        const char* sql =
            "SELECT COALESCE(key_remote_jid,''), COALESCE(data,''), COALESCE(timestamp,0) "
            "FROM messages LIMIT 5000;";
        if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) == SQLITE_OK) {
            while (sqlite3_step(st) == SQLITE_ROW) {
                pushItem("{\"type\":\"whatsapp\",\"contact\":\"" + jsonEscape(colStr(st, 0)) +
                         "\",\"text\":\"" + jsonEscape(colStr(st, 1)) +
                         "\",\"timestamp\":" + std::to_string(sqlite3_column_int64(st, 2)) + "}");
            }
            sqlite3_finalize(st);
        }
    } else {
        out.kind = "generic_sqlite";
    }
    liveJson += "]";
    sqlite3_close(db);

    const auto deleted = carveSqliteDeletedRecords(dbPath, 2000u);
    out.deletedCount = deleted.size();

    std::string delJson = "[";
    for (size_t i = 0; i < deleted.size(); ++i) {
        if (i > 0) delJson += ",";
        delJson += "{\"source\":\"" + jsonEscape(deleted[i].source) +
                   "\",\"page\":" + std::to_string(deleted[i].pageNumber) +
                   ",\"offset\":" + std::to_string(deleted[i].offsetInPage) +
                   ",\"fields\":[";
        for (size_t k = 0; k < deleted[i].fields.size(); ++k) {
            if (k > 0) delJson += ",";
            delJson += "\"" + jsonEscape(deleted[i].fields[k]) + "\"";
        }
        delJson += "]}";
    }
    delJson += "]";

    out.json = "{\"kind\":\"" + out.kind +
               "\",\"liveCount\":" + std::to_string(out.liveCount) +
               ",\"deletedCount\":" + std::to_string(out.deletedCount) +
               ",\"live\":" + liveJson +
               ",\"deleted\":" + delJson + "}";
    return true;
}

} // namespace forensic
} // namespace byteback
