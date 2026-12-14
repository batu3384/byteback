#include "forensic/nsrl_lookup.h"
#include "recovery/path_util.h"
#include "sqlite3.h"

#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>

namespace forensic {

namespace {

uint64_t fnv1a64(const std::string& s) {
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : s) {
        h ^= static_cast<uint64_t>(c);
        h *= 1099511628211ULL;
    }
    return h;
}

// Store imported text/CSV cache DB in a writable temp directory (never next to
// read-only evidence/optical media).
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

} // namespace

NsrlLookup::~NsrlLookup() {
    closeDb();
}

void NsrlLookup::closeDb() {
    if (!db_) return;
    sqlite3_close(static_cast<sqlite3*>(db_));
    db_ = nullptr;
    tableName_ = "nsrl";
    caseInsensitive_ = false;
}

bool NsrlLookup::ensureDb(const std::string& sqlitePath) {
    closeDb();
    sqlite3* db = nullptr;
    if (sqlite3_open(sqlitePath.c_str(), &db) != SQLITE_OK) {
        if (db) sqlite3_close(db);
        return false;
    }
    sqlite3_exec(db, "PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;", nullptr, nullptr, nullptr);
    if (sqlite3_exec(db, "CREATE TABLE IF NOT EXISTS nsrl(md5 TEXT PRIMARY KEY);", nullptr, nullptr, nullptr) != SQLITE_OK) {
        sqlite3_close(db);
        return false;
    }
    db_ = db;
    tableName_ = "nsrl";
    caseInsensitive_ = false;
    return true;
}

bool NsrlLookup::normalizeMd5(std::string& hex) {
    if (hex.size() != 32) return false;
    for (char& c : hex) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return true;
}

bool NsrlLookup::loadFromFile(const std::string& path) {
    // Direct read-only support for official NIST NSRL RDSv3 SQLite databases (FILE table)
    // and prebuilt Byteback NSRL SQLite files without copying.
    if (hasSqliteMagic(path)) {
        closeDb();
        sqlite3* db = nullptr;
        if (sqlite3_open_v2(path.c_str(), &db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
            if (db) sqlite3_close(db);
            return false;
        }
        if (sqliteTableHasMd5(db, "FILE")) {
            db_ = db;
            tableName_ = "FILE";
            caseInsensitive_ = true;
            lastPath_ = path;
            return true;
        }
        if (sqliteTableHasMd5(db, "nsrl")) {
            db_ = db;
            tableName_ = "nsrl";
            caseInsensitive_ = true;
            lastPath_ = path;
            return true;
        }
        sqlite3_close(db);
        return false;
    }

    std::ifstream in(byteback::utf8Path(path));
    if (!in.is_open()) return false;

    if (!ensureDb(cacheSqlitePathFor(path))) return false;
    sqlite3* db = static_cast<sqlite3*>(db_);
    sqlite3_exec(db, "DELETE FROM nsrl;", nullptr, nullptr, nullptr);
    sqlite3_exec(db, "BEGIN;", nullptr, nullptr, nullptr);

    sqlite3_stmt* ins = nullptr;
    if (sqlite3_prepare_v2(db, "INSERT OR IGNORE INTO nsrl(md5) VALUES(?)", -1, &ins, nullptr) != SQLITE_OK) {
        sqlite3_exec(db, "ROLLBACK;", nullptr, nullptr, nullptr);
        closeDb();
        return false;
    }

    auto strip = [](std::string token) {
        while (!token.empty() && (token.front() == '"' || token.front() == ' ' || token.front() == '\t')) {
            token.erase(token.begin());
        }
        while (!token.empty() && (token.back() == '"' || token.back() == ' ' ||
                                  token.back() == '\t' || token.back() == '\r')) {
            token.pop_back();
        }
        return token;
    };

    lastPath_ = path;
    std::string line;
    while (std::getline(in, line)) {
        if (line.empty() || line[0] == '#') continue;
        size_t start = 0;
        while (start <= line.size()) {
            const auto comma = line.find(',', start);
            const std::string token = strip(
                comma == std::string::npos ? line.substr(start) : line.substr(start, comma - start));
            std::string hex = token;
            if (normalizeMd5(hex)) {
                sqlite3_reset(ins);
                sqlite3_bind_text(ins, 1, hex.c_str(), 32, SQLITE_TRANSIENT);
                sqlite3_step(ins);
            }
            if (comma == std::string::npos) break;
            start = comma + 1;
        }
    }
    sqlite3_finalize(ins);
    sqlite3_exec(db, "COMMIT;", nullptr, nullptr, nullptr);
    return true;
}

void NsrlLookup::clear() {
    closeDb();
    lastPath_.clear();
}

bool NsrlLookup::contains(const std::string& md5Hex) const {
    if (!db_) return false;
    std::string key = md5Hex;
    if (!normalizeMd5(key)) return false;
    sqlite3_stmt* st = nullptr;
    sqlite3* db = static_cast<sqlite3*>(db_);
    // NIST RDSv3 FILE.md5 stores uppercase hex; check both lowercase and uppercase so primary-key index is used.
    const std::string sql = caseInsensitive_
        ? ("SELECT 1 FROM " + tableName_ + " WHERE md5=? OR md5=? LIMIT 1")
        : ("SELECT 1 FROM " + tableName_ + " WHERE md5=? LIMIT 1");
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) {
        return false;
    }
    sqlite3_bind_text(st, 1, key.c_str(), 32, SQLITE_TRANSIENT);
    std::string upper = key;
    if (caseInsensitive_) {
        for (char& c : upper) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        sqlite3_bind_text(st, 2, upper.c_str(), 32, SQLITE_TRANSIENT);
    }
    bool hit = sqlite3_step(st) == SQLITE_ROW;
    sqlite3_finalize(st);
    return hit;
}

size_t NsrlLookup::size() const {
    if (!db_) return 0;
    sqlite3_stmt* st = nullptr;
    sqlite3* db = static_cast<sqlite3*>(db_);
    const std::string sql = "SELECT COUNT(*) FROM " + tableName_;
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) {
        return 0;
    }
    size_t n = 0;
    if (sqlite3_step(st) == SQLITE_ROW) n = static_cast<size_t>(sqlite3_column_int64(st, 0));
    sqlite3_finalize(st);
    return n;
}

} // namespace forensic
