#include "forensic/nsrl_lookup.h"
#include "recovery/path_util.h"
#include "sqlite3.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>

namespace forensic {

namespace {

constexpr size_t kMaxBloomWords = size_t{1} << 23; // 64 MiB (8,388,608 * 8 bytes)

uint64_t fnv1a64(const std::string& s) {
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : s) {
        h ^= static_cast<uint64_t>(c);
        h *= 1099511628211ULL;
    }
    return h;
}

inline uint64_t mix64(uint64_t x) noexcept {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

inline uint64_t bloomWordIndex(const NsrlLookup::Md5Key& k, uint64_t mask) noexcept {
    return mix64(k.hi ^ (k.lo * 0x9e3779b97f4a7c15ULL)) & mask;
}

inline uint64_t bloomWordBits(const NsrlLookup::Md5Key& k) noexcept {
    const uint64_t h = mix64(k.lo ^ (k.hi * 0x9e3779b97f4a7c15ULL) ^ 0x517cc1b727220a95ULL);
    return (uint64_t{1} << (h & 63u)) |
           (uint64_t{1} << ((h >> 16) & 63u)) |
           (uint64_t{1} << ((h >> 32) & 63u)) |
           (uint64_t{1} << ((h >> 48) & 63u));
}

size_t computeBloomWords(size_t entryCount) {
    if (entryCount == 0u) return 0u;
    const uint64_t bits = (entryCount <= (UINT64_MAX - 63ull) / 10ull)
                              ? (static_cast<uint64_t>(entryCount) * 10ull)
                              : UINT64_MAX;
    uint64_t needWords = (bits + 63ull) / 64ull;
    if (needWords < 1ull) needWords = 1ull;
    if (needWords >= static_cast<uint64_t>(kMaxBloomWords)) return kMaxBloomWords;
    size_t words = 1u;
    while (words < static_cast<size_t>(needWords) && words < kMaxBloomWords) {
        words <<= 1u;
    }
    return words;
}

void initBloom(NsrlLookup::FastSet& set, size_t expectedEntries) {
    const size_t words = computeBloomWords(expectedEntries);
    set.bloomWords.assign(words, 0ull);
    set.bloomMask = words > 0u ? static_cast<uint64_t>(words - 1u) : 0ull;
}

inline void bloomInsert(NsrlLookup::FastSet& set, const NsrlLookup::Md5Key& k) noexcept {
    if (set.bloomWords.empty()) return;
    set.bloomWords[bloomWordIndex(k, set.bloomMask)] |= bloomWordBits(k);
}

inline int hexNibble(unsigned char c) noexcept {
    if (c >= '0' && c <= '9') return static_cast<int>(c - '0');
    if (c >= 'a' && c <= 'f') return static_cast<int>(c - 'a' + 10);
    if (c >= 'A' && c <= 'F') return static_cast<int>(c - 'A' + 10);
    return -1;
}

void formatMd5Hex(const NsrlLookup::Md5Key& k, char out[33], bool upper) noexcept {
    static constexpr char kLower[] = "0123456789abcdef";
    static constexpr char kUpper[] = "0123456789ABCDEF";
    const char* digits = upper ? kUpper : kLower;
    for (int i = 15; i >= 0; --i) {
        out[i] = digits[(k.hi >> ((15 - i) * 4)) & 0xFu];
    }
    for (int i = 15; i >= 0; --i) {
        out[16 + i] = digits[(k.lo >> ((15 - i) * 4)) & 0xFu];
    }
    out[32] = '\0';
}

// Store spilled text/CSV cache DB in a writable temp directory (never next to
// read-only evidence/optical media). Only needed if a text list exceeds maxInMemoryKeys_.
std::string cacheSqlitePathFor(const std::string& src) {
    std::error_code ec;
    auto cacheDir = std::filesystem::temp_directory_path(ec) / "byteback-nsrl-cache";
    if (!ec) std::filesystem::create_directories(cacheDir, ec);
    char hex[20];
    std::snprintf(hex, sizeof(hex), "%016llx", static_cast<unsigned long long>(fnv1a64(src)));
    return (cacheDir / (std::string("nsrl_") + hex + ".sqlite")).u8string();
}

bool hasSqliteMagic(const std::string& path) {
    std::ifstream f(byteback::utf8Path(path), std::ios::binary);
    if (!f) return false;
    char hdr[16]{};
    f.read(hdr, 16);
    return f.gcount() == 16 && std::memcmp(hdr, "SQLite format 3\0", 16) == 0;
}

bool sqliteTableHasMd5(sqlite3* db, const char* table) {
    sqlite3_stmt* st = nullptr;
    const std::string sql = std::string("PRAGMA table_info(") + table + ");";
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) return false;
    bool found = false;
    while (sqlite3_step(st) == SQLITE_ROW) {
        const unsigned char* col = sqlite3_column_text(st, 1);
        if (!col) continue;
        std::string name(reinterpret_cast<const char*>(col));
        for (char& c : name) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (name == "md5") { found = true; break; }
    }
    sqlite3_finalize(st);
    return found;
}

sqlite3_stmt* prepareLookupStmt(sqlite3* db, const std::string& tableName, bool caseInsensitive) {
    const std::string sql = caseInsensitive
        ? ("SELECT 1 FROM " + tableName + " WHERE md5=? OR md5=? LIMIT 1")
        : ("SELECT 1 FROM " + tableName + " WHERE md5=? LIMIT 1");
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) {
        if (st) sqlite3_finalize(st);
        return nullptr;
    }
    return st;
}

} // namespace

NsrlLookup::~NsrlLookup() {
    closeDb();
}

void NsrlLookup::closeDb() {
    std::lock_guard<std::mutex> lk(dbMu_);
    if (lookupStmt_) {
        sqlite3_finalize(static_cast<sqlite3_stmt*>(lookupStmt_));
        lookupStmt_ = nullptr;
    }
    if (db_) {
        sqlite3_close(static_cast<sqlite3*>(db_));
        db_ = nullptr;
    }
    tableName_ = "nsrl";
    caseInsensitive_ = false;
}

bool NsrlLookup::parseMd5(const char* hex, size_t len, Md5Key& out) noexcept {
    if (!hex || len != 32u) return false;
    uint64_t hi = 0;
    uint64_t lo = 0;
    for (size_t i = 0; i < 16u; ++i) {
        const int v = hexNibble(static_cast<unsigned char>(hex[i]));
        if (v < 0) return false;
        hi = (hi << 4) | static_cast<uint64_t>(v);
    }
    for (size_t i = 16u; i < 32u; ++i) {
        const int v = hexNibble(static_cast<unsigned char>(hex[i]));
        if (v < 0) return false;
        lo = (lo << 4) | static_cast<uint64_t>(v);
    }
    out.hi = hi;
    out.lo = lo;
    return true;
}

bool NsrlLookup::normalizeMd5(std::string& hex) {
    if (hex.size() != 32u) return false;
    for (char& c : hex) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return true;
}

bool NsrlLookup::loadFromFile(const std::string& path) {
    // 1. Direct read-only load for official NIST NSRL RDSv3 SQLite databases
    //    (FILE table) and prebuilt Byteback NSRL SQLite files.
    if (hasSqliteMagic(path)) {
        sqlite3* db = nullptr;
        if (sqlite3_open_v2(path.c_str(), &db,
                            SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nullptr) != SQLITE_OK) {
            if (db) sqlite3_close(db);
            return false;
        }
        std::string table;
        if (sqliteTableHasMd5(db, "FILE")) {
            table = "FILE";
        } else if (sqliteTableHasMd5(db, "nsrl")) {
            table = "nsrl";
        } else {
            sqlite3_close(db);
            return false;
        }

        size_t rowCount = 0;
        {
            sqlite3_stmt* cnt = nullptr;
            const std::string cntSql = "SELECT COUNT(*) FROM " + table;
            if (sqlite3_prepare_v2(db, cntSql.c_str(), -1, &cnt, nullptr) == SQLITE_OK) {
                if (sqlite3_step(cnt) == SQLITE_ROW) {
                    const int64_t raw = sqlite3_column_int64(cnt, 0);
                    if (raw > 0) rowCount = static_cast<size_t>(raw);
                }
                sqlite3_finalize(cnt);
            }
        }

        FastSet nextSet;
        const std::string selSql = "SELECT md5 FROM " + table;
        sqlite3_stmt* sel = nullptr;
        if (sqlite3_prepare_v2(db, selSql.c_str(), -1, &sel, nullptr) != SQLITE_OK) {
            sqlite3_close(db);
            return false;
        }

        if (rowCount <= maxInMemoryKeys_) {
            nextSet.sortedKeys.reserve(rowCount);
            while (sqlite3_step(sel) == SQLITE_ROW) {
                const char* txt = reinterpret_cast<const char*>(sqlite3_column_text(sel, 0));
                const int len = sqlite3_column_bytes(sel, 0);
                Md5Key key;
                if (txt && len == 32 && parseMd5(txt, 32u, key)) {
                    nextSet.sortedKeys.push_back(key);
                }
            }
            sqlite3_finalize(sel);
            sqlite3_close(db);

            std::sort(nextSet.sortedKeys.begin(), nextSet.sortedKeys.end());
            nextSet.sortedKeys.erase(
                std::unique(nextSet.sortedKeys.begin(), nextSet.sortedKeys.end()),
                nextSet.sortedKeys.end());
            nextSet.totalCount = nextSet.sortedKeys.size();
            nextSet.completeInMemory = true;
            initBloom(nextSet, nextSet.totalCount);
            for (const Md5Key& k : nextSet.sortedKeys) bloomInsert(nextSet, k);

            closeDb();
            fastSet_ = std::move(nextSet);
            lastPath_ = path;
            return true;
        }

        // > maxInMemoryKeys_ (e.g. full NIST RDSv3 >5M rows): build lock-free
        // Bloom filter in RAM and keep a cached prepared read-only statement.
        initBloom(nextSet, rowCount);
        size_t validCount = 0;
        while (sqlite3_step(sel) == SQLITE_ROW) {
            const char* txt = reinterpret_cast<const char*>(sqlite3_column_text(sel, 0));
            const int len = sqlite3_column_bytes(sel, 0);
            Md5Key key;
            if (txt && len == 32 && parseMd5(txt, 32u, key)) {
                bloomInsert(nextSet, key);
                ++validCount;
            }
        }
        sqlite3_finalize(sel);

        sqlite3_stmt* cached = prepareLookupStmt(db, table, true);
        if (!cached) {
            sqlite3_close(db);
            return false;
        }
        nextSet.completeInMemory = false;
        nextSet.totalCount = validCount;

        closeDb();
        {
            std::lock_guard<std::mutex> lk(dbMu_);
            db_ = db;
            lookupStmt_ = cached;
            tableName_ = std::move(table);
            caseInsensitive_ = true;
        }
        fastSet_ = std::move(nextSet);
        lastPath_ = path;
        return true;
    }

    // 2. Text / CSV hash list: parse straight into compact 128-bit Md5Keys in
    //    RAM (zero SQLite disk I/O for <= maxInMemoryKeys_). Only spills to a
    //    temp SQLite DB if unique hashes genuinely exceed maxInMemoryKeys_.
    std::ifstream in(byteback::utf8Path(path));
    if (!in.is_open()) return false;

    std::vector<Md5Key> keys;
    sqlite3* spillDb = nullptr;
    sqlite3_stmt* spillIns = nullptr;
    bool spilled = false;

    auto insertSpillKey = [&](const Md5Key& k) {
        char hex[33];
        formatMd5Hex(k, hex, false);
        sqlite3_reset(spillIns);
        sqlite3_bind_text(spillIns, 1, hex, 32, SQLITE_TRANSIENT);
        sqlite3_step(spillIns);
    };

    auto beginSpill = [&]() -> bool {
        const std::string cachePath = cacheSqlitePathFor(path);
        if (sqlite3_open_v2(cachePath.c_str(), &spillDb,
                            SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                            nullptr) != SQLITE_OK) {
            if (spillDb) { sqlite3_close(spillDb); spillDb = nullptr; }
            return false;
        }
        sqlite3_exec(spillDb, "PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;", nullptr, nullptr, nullptr);
        if (sqlite3_exec(spillDb, "CREATE TABLE IF NOT EXISTS nsrl(md5 TEXT PRIMARY KEY); DELETE FROM nsrl; BEGIN;",
                         nullptr, nullptr, nullptr) != SQLITE_OK) {
            sqlite3_close(spillDb);
            spillDb = nullptr;
            return false;
        }
        if (sqlite3_prepare_v2(spillDb, "INSERT OR IGNORE INTO nsrl(md5) VALUES(?)",
                               -1, &spillIns, nullptr) != SQLITE_OK) {
            sqlite3_exec(spillDb, "ROLLBACK;", nullptr, nullptr, nullptr);
            sqlite3_close(spillDb);
            spillDb = nullptr;
            return false;
        }
        for (const Md5Key& existing : keys) insertSpillKey(existing);
        keys.clear();
        keys.shrink_to_fit();
        spilled = true;
        return true;
    };

    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#') continue;
        size_t start = 0;
        while (start <= line.size()) {
            const size_t comma = line.find(',', start);
            size_t tokStart = start;
            size_t tokEnd = (comma == std::string::npos) ? line.size() : comma;
            while (tokStart < tokEnd &&
                   (line[tokStart] == '"' || line[tokStart] == ' ' || line[tokStart] == '\t')) {
                ++tokStart;
            }
            while (tokEnd > tokStart &&
                   (line[tokEnd - 1] == '"' || line[tokEnd - 1] == ' ' ||
                    line[tokEnd - 1] == '\t' || line[tokEnd - 1] == '\r')) {
                --tokEnd;
            }
            Md5Key key;
            if (tokEnd - tokStart == 32u && parseMd5(line.data() + tokStart, 32u, key)) {
                if (spilled) {
                    insertSpillKey(key);
                } else {
                    if (keys.size() >= maxInMemoryKeys_) {
                        std::sort(keys.begin(), keys.end());
                        keys.erase(std::unique(keys.begin(), keys.end()), keys.end());
                        if (keys.size() >= maxInMemoryKeys_) {
                            if (!beginSpill()) return false;
                            insertSpillKey(key);
                        } else {
                            keys.push_back(key);
                        }
                    } else {
                        keys.push_back(key);
                    }
                }
            }
            if (comma == std::string::npos) break;
            start = comma + 1u;
        }
    }

    if (!spilled) {
        std::sort(keys.begin(), keys.end());
        keys.erase(std::unique(keys.begin(), keys.end()), keys.end());

        FastSet nextSet;
        nextSet.sortedKeys = std::move(keys);
        nextSet.totalCount = nextSet.sortedKeys.size();
        nextSet.completeInMemory = true;
        initBloom(nextSet, nextSet.totalCount);
        for (const Md5Key& k : nextSet.sortedKeys) bloomInsert(nextSet, k);

        closeDb();
        fastSet_ = std::move(nextSet);
        lastPath_ = path;
        return true;
    }

    sqlite3_finalize(spillIns);
    spillIns = nullptr;
    sqlite3_exec(spillDb, "COMMIT;", nullptr, nullptr, nullptr);

    size_t spilledCount = 0;
    {
        sqlite3_stmt* cnt = nullptr;
        if (sqlite3_prepare_v2(spillDb, "SELECT COUNT(*) FROM nsrl", -1, &cnt, nullptr) == SQLITE_OK) {
            if (sqlite3_step(cnt) == SQLITE_ROW) {
                const int64_t raw = sqlite3_column_int64(cnt, 0);
                if (raw > 0) spilledCount = static_cast<size_t>(raw);
            }
            sqlite3_finalize(cnt);
        }
    }

    FastSet nextSet;
    initBloom(nextSet, spilledCount);
    nextSet.completeInMemory = false;
    nextSet.totalCount = spilledCount;
    {
        sqlite3_stmt* sel = nullptr;
        if (sqlite3_prepare_v2(spillDb, "SELECT md5 FROM nsrl", -1, &sel, nullptr) == SQLITE_OK) {
            while (sqlite3_step(sel) == SQLITE_ROW) {
                const char* txt = reinterpret_cast<const char*>(sqlite3_column_text(sel, 0));
                const int len = sqlite3_column_bytes(sel, 0);
                Md5Key key;
                if (txt && len == 32 && parseMd5(txt, 32u, key)) {
                    bloomInsert(nextSet, key);
                }
            }
            sqlite3_finalize(sel);
        }
    }

    sqlite3_stmt* cached = prepareLookupStmt(spillDb, "nsrl", false);
    if (!cached) {
        sqlite3_close(spillDb);
        return false;
    }

    closeDb();
    {
        std::lock_guard<std::mutex> lk(dbMu_);
        db_ = spillDb;
        lookupStmt_ = cached;
        tableName_ = "nsrl";
        caseInsensitive_ = false;
    }
    fastSet_ = std::move(nextSet);
    lastPath_ = path;
    return true;
}

void NsrlLookup::clear() {
    closeDb();
    fastSet_ = FastSet{};
    lastPath_.clear();
}

bool NsrlLookup::contains(const std::string& md5Hex) const {
    return contains(md5Hex.data(), md5Hex.size());
}

bool NsrlLookup::contains(const char* md5Hex, size_t len) const {
    if (fastSet_.totalCount == 0u || fastSet_.bloomWords.empty()) return false;
    Md5Key key;
    if (!parseMd5(md5Hex, len, key)) return false;

    // Lock-free 64-bit split-block Bloom filter check (~5 ns, 1 cache line).
    const uint64_t idx = bloomWordIndex(key, fastSet_.bloomMask);
    const uint64_t bits = bloomWordBits(key);
    if ((fastSet_.bloomWords[idx] & bits) != bits) return false;

    // 100% lock-free binary search when complete set is resident in memory.
    if (fastSet_.completeInMemory) {
        return std::binary_search(fastSet_.sortedKeys.begin(), fastSet_.sortedKeys.end(), key);
    }

    // Fallback for >5M-row DBs: reuse cached prepared SQLite statement under dbMu_.
    std::lock_guard<std::mutex> lk(dbMu_);
    if (!db_ || !lookupStmt_) return false;
    char lower[33];
    formatMd5Hex(key, lower, false);
    sqlite3_stmt* st = static_cast<sqlite3_stmt*>(lookupStmt_);
    sqlite3_reset(st);
    sqlite3_clear_bindings(st);
    sqlite3_bind_text(st, 1, lower, 32, SQLITE_TRANSIENT);
    if (caseInsensitive_) {
        char upper[33];
        formatMd5Hex(key, upper, true);
        sqlite3_bind_text(st, 2, upper, 32, SQLITE_TRANSIENT);
    }
    const bool hit = (sqlite3_step(st) == SQLITE_ROW);
    sqlite3_reset(st);
    return hit;
}

size_t NsrlLookup::size() const {
    return fastSet_.totalCount;
}

} // namespace forensic
