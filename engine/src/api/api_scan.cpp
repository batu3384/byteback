// api_scan.cpp — scan lifecycle of the plain-C facade, wrapping
// ScanCoordinator. Mirrors the bridge scan pipeline (bridge_scan.cpp)
// without the N-API delivery machinery: records stream to the scan database
// in batches AND to the caller as marshalled bb_file_entry arrays, pause is
// the engine's checkpoint-stop model, and resume restarts the scan from the
// captured checkpoint inside the same session.
//
// Threading: ScanCoordinator emits every record/progress/checkpoint callback
// on its single scan thread (the parallel carve phase funnels emission
// through one consumer — see scan_coordinator.cpp), so the session's buffers
// are only ever touched by that thread, or by a caller thread after the scan
// thread is joined. bb_scan_destroy joins it; no callback outlives it.
#include "byteback_api.h"
#include "api_common.h"
#include "api_session.h"
#include "scan_coordinator.h"
#include "byteback_db.h"
#include "byteback_carver.h"
#include "byteback_io.h"
#include "scan/dedup_index.h"
#include "scan/discovery_sources.h"
#include "recovery/path_util.h"
#include "forensic/audit_logger.h"
#include "byteback_fs.h"
#include "fs/apfs_container.h"
#include "fs/bitlocker_unlock.h"
#include "fs/ldm_parser.h"
#include "fs/lvm_parser.h"
#include "fs/storage_spaces.h"
#include "fs/vmfs_parser.h"
#include "fs/zfs_parser.h"
#include "io/remote_source.h"
#include "agent/remote_protocol.h"
#include "search/content_search.h"
#include "fs/luks.h"
#include "fs/veracrypt.h"
#include "fs/vss_raw.h"
#include "fs/ios_backup.h"
#include "fs/android_source.h"
#include "io/network_source.h"
#include "crypto/ecryptfs.h"
#include "crypto/wd_bridge.h"
#include "io/runtime_image_volume.h"
#include "io/io_error_policy.h"
#include "imager/thermal_guard.h"
#include "../../third_party/sqlite3.h"

#include <algorithm>
#include <cctype>
#include <atomic>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <memory>
#include <map>
#include <mutex>
#include <new>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <windows.h>
#endif

namespace byteback::api {

namespace {
thread_local std::string g_error;
} // namespace

void setError(const std::string& msg) { g_error = msg; }
const char* errorSlot() { return g_error.c_str(); }

// Parse a non-negative physical drive index from either a "PhysicalDriveN"
// spelling (case-insensitive, e.g. "\\.\PhysicalDrive0" / "\\?\PhysicalDrive2")
// or a bare non-negative decimal string ("0", "1", ... produced by resolveSource).
// Returns -1 for image paths, "raid", negative numbers, or strings with trailing junk.
int parsePhysicalDriveIndexFromPath(const std::string& drivePath) {
    if (drivePath.empty()) return -1;
    std::string lower;
    lower.reserve(drivePath.size());
    for (char c : drivePath) lower.push_back(asciiLower(c));
    const auto pos = lower.rfind("physicaldrive");
    const char* start = nullptr;
    const char* end = drivePath.c_str() + drivePath.size();
    if (pos != std::string::npos) {
        start = drivePath.c_str() + pos + 13;
    } else {
        start = drivePath.c_str();
    }
    if (start >= end || *start < '0' || *start > '9') return -1;
    int val = -1;
    auto res = std::from_chars(start, end, val);
    if (res.ec == std::errc() && res.ptr == end && val >= 0) {
        return val;
    }
    return -1;
}

} // namespace byteback::api

namespace {

// Single-active-scan enforcement, mirroring the bridge's heavyOps
// serialization. Scan phase/progress state is isolated per coordinator via
// ScanCoordinator::phaseState(), and a session holds this facade slot only
// while its scan thread is alive — a checkpoint-stopped (paused) scan
// releases it and bb_scan_resume re-acquires it.
std::atomic<bool> g_facadeScanActive{false};

bool tryAcquireScanSlot() {
    bool expected = false;
    return g_facadeScanActive.compare_exchange_strong(expected, true);
}

// Audit logger registry, keyed by the canonical database file identity
// (N1): one hash-chained log per scan db. Sessions on the same db share one
// logger, so the chain stays single-writer even when sessions overlap in
// time; sessions on different dbs can never cross-write, which the
// process-wide AuditLogger singleton could not guarantee — re-initializing
// it per scan db rebinds the file while older sessions' queued events are
// still draining, and synchronous critical writers land in whichever file
// is current. The registry holds weak refs only: the last session using a
// db shuts the logger down inside bb_scan_destroy.
//
// The key is NOT the verbatim db_path string: the filesystem resolves
// aliases (slash variants, case variants on case-insensitive volumes,
// relative-vs-absolute spellings, junctions/symlinks, "/./" components) that
// verbatim keying would treat as distinct databases. Two logger objects
// writing one physical .audit.log each read the same tail hash in
// Initialize and then compute sibling next-hashes — the chain forks at the
// first interleaving. The db file always exists by the time the logger is
// requested (MetadataStore::open ran first), so std::filesystem::canonical
// resolves it.
// Slot states per key: the weak is LIVE (shareable), EXPIRED/non-empty or
// EMPTY (a deleter or an in-flight construction owns resolution — creators
// must wait), or the entry is ABSENT (no logger, safe to claim). Erasure is
// the "safe to reincarnate" signal and only ever happens after the dying
// logger's destructor has completed inside the registry mutex, so a
// creator that waits for absence can never Initialize while the previous
// logger is still draining. Every state transition notifies the CV.
std::mutex g_auditRegistryMu;
std::condition_variable g_auditRegistryCv;
std::unordered_map<std::string, std::weak_ptr<forensic::AuditLogger>> g_auditRegistry;

std::string auditKeyForDb(const std::string& dbPath) {
    std::error_code ec;
    const auto canon = std::filesystem::canonical(byteback::utf8Path(dbPath), ec);
    std::string key;
    if (!ec) {
        key = byteback::pathToUtf8(canon);
    } else {
        // Abnormal (the store opened this db moments ago): fall back to a
        // normalized absolute spelling — weaker aliasing resistance, but
        // never a key for the wrong database before the case fold below.
        const auto abs = std::filesystem::absolute(byteback::utf8Path(dbPath), ec);
        key = ec ? dbPath : byteback::pathToUtf8(abs.lexically_normal());
    }
#ifdef _WIN32
    // Default Windows volumes are case-insensitive and slash-agnostic, and
    // canonical() does not fold case: fold both so case/slash variants of
    // one file share the logger. shortcut: NTFS per-directory case
    // sensitivity (fsutil setCaseSensitiveInfo) can make a case-folded pair
    // two genuinely distinct files, which this fold would incorrectly merge
    // into one chain — accepted limitation, upgrade to an OS file identity
    // (volume serial + file index) if that configuration matters in
    // practice. The fold direction was chosen because the chain fork it
    // prevents on ordinary volumes is the far worse failure.
    for (char& c : key) {
        if (c == '/') c = '\\';
        c = byteback::api::asciiLower(c);
    }
#endif
    return key;
}

// Deleter for registry-managed loggers. Destruction ordering is the whole
// point: the destructor (Shutdown — drain, join, close) runs to completion
// INSIDE the registry mutex and BEFORE the entry is erased, so entry
// absence is a guarantee that no writer of the previous generation still
// exists. The erase is conditioned on the entry being expired: a live
// entry would belong to a logger whose strong refs have not run out, which
// cannot be this one. Erase-on-death also bounds registry memory to live
// sessions. The notify wakes creators waiting for reincarnation safety.
// const&: shared_ptr deleters must not throw, and copying the key string
// inside the deleter could allocate — the copy happens once at capture time
// instead, inside the claim-canceling try in auditLoggerForDb.
void auditLoggerDelete(const std::string& key, forensic::AuditLogger* dying) {
    {
        std::lock_guard<std::mutex> registryLock(g_auditRegistryMu);
        delete dying;
        const auto it = g_auditRegistry.find(key);
        if (it != g_auditRegistry.end() && it->second.expired())
            g_auditRegistry.erase(it);
    }
    g_auditRegistryCv.notify_all();
}

std::shared_ptr<forensic::AuditLogger> auditLoggerForDb(const std::string& dbPath) {
    const std::string key = auditKeyForDb(dbPath) + ".audit.log";
    std::unique_lock<std::mutex> lock(g_auditRegistryMu);
    for (;;) {
        const auto it = g_auditRegistry.find(key);
        if (it == g_auditRegistry.end()) break;
        if (std::shared_ptr<forensic::AuditLogger> live = it->second.lock())
            return live;
        // The entry is expired or empty: either the last reference already
        // dropped and its deleter is in flight (it will erase + notify when
        // destruction is complete), or another creator is mid-construction
        // (it will publish or erase + notify). Constructing now would read
        // the chain tail before the dying logger's final entries drain —
        // the stale-tail fork — so wait for the resolution instead.
        g_auditRegistryCv.wait(lock);
    }
    // Claim the key with an empty weak: other creators read it as
    // resolution-in-progress and wait. Construction and Initialize run
    // OUTSIDE the registry mutex — if anything throws here the custom
    // deleter can fire (shared_ptr control-block failure) or not fire, but
    // it never re-enters a mutex this thread still holds.
    g_auditRegistry[key] = {};
    lock.unlock();

    // Exception-safety of the claim critical path: every allocation needed
    // between the claim and the ownership transfer happens inside this try,
    // so any throw lands in the catch, which cancels the claim and wakes
    // the waiters — the claimed slot can never be orphaned into a permanent
    // wait. (Allocation injection is impractical to test black-box; the
    // guarantee is structural — enumerate the operations: keyHolder
    // construction, new, Initialize, the path concatenation inside
    // Initialize's argument, and nothing else throwing remains outside.)
    std::shared_ptr<const std::string> keyHolder;
    forensic::AuditLogger* raw = nullptr;
    try {
        keyHolder = std::make_shared<const std::string>(key);
        raw = new forensic::AuditLogger();
        raw->Initialize(dbPath + ".audit.log");
    } catch (...) {
        delete raw;
        lock.lock();
        g_auditRegistry.erase(key);
        lock.unlock();
        g_auditRegistryCv.notify_all();
        throw;
    }
    // The lambda captures the key through the shared_ptr, so copying the
    // lambda into the control block is noexcept. The only fallible step
    // left is the control-block allocation itself, and a throw there
    // invokes the deleter by the shared_ptr contract — which erases the
    // (empty, expired) claim, deletes the object, and notifies.
    std::shared_ptr<forensic::AuditLogger> fresh(
        raw, [keyHolder](forensic::AuditLogger* dying) { auditLoggerDelete(*keyHolder, dying); });

    lock.lock();
    g_auditRegistry[key] = fresh;
    lock.unlock();
    g_auditRegistryCv.notify_all();
    return fresh;
}

} // namespace

// struct bb_scan_session lives in api_session.h — shared with
// api_recovery.cpp, which extends it with the recovery worker state.

namespace {

using byteback::api::asciiLower;
using byteback::api::copyTruncated;
using byteback::api::setError;

// No numeric file-type id exists in scan results: the carver's signature id
// (FileSignature.id / ActiveCarve.sigId) is internal to the carve state
// machine and is never stamped on FileRecord — what crosses the scan
// boundary is the subtype-resolved extension and the category. type_tag is
// therefore FNV-1a of a normalized type key: the lowercased extension
// without its leading dot when present (so "jpg" from metadata and ".jpg"
// from the carver hash alike — the tag is stable across scan sources and
// unique per type up to hash collision), falling back to the category for
// extension-less records. The key namespaces are prefixed so an extension
// can never collide with a category.
uint32_t typeTagOf(const byteback::FileRecord& fr) {
    std::string key;
    if (!fr.extension.empty()) {
        key = "ext:";
        for (const char c : fr.extension) {
            if (c == '.' && key.size() == 4) continue; // strip one leading dot
            key.push_back(asciiLower(c));
        }
    } else {
        key = "cat:" + fr.category;
    }
    uint32_t h = 2166136261u;
    for (const unsigned char c : key) {
        h ^= c;
        h *= 16777619u;
    }
    return h;
}

void marshalEntry(bb_file_entry& out, const byteback::FileRecord& fr) {
    copyTruncated(out.path, sizeof(out.path), fr.path);
    copyTruncated(out.name, sizeof(out.name), fr.name);
    out.size_bytes = fr.sizeBytes;
    // confidence_tier mirrors the renderer's triage mapping
    // (results-view-utils.ts confidenceTier): >=80 good(2), >=50 fair(1),
    // everything below — including 0/unknown — poor(0).
    out.confidence_tier = fr.confidence >= 80 ? 2 : fr.confidence >= 50 ? 1 : 0;
    out.type_tag = typeTagOf(fr);
}

std::string columnText(sqlite3_stmt* stmt, int col) {
    const char* text = reinterpret_cast<const char*>(sqlite3_column_text(stmt, col));
    return text ? std::string(text, static_cast<size_t>(sqlite3_column_bytes(stmt, col)))
                : std::string();
}

// One keyset page of a scan's rows, marshalled through marshalEntry — the same
// conversion the streaming path uses. Returns false with the error slot set.
bool queryFilePage(sqlite3* db, int64_t scanId, uint64_t afterFileId, uint32_t limit,
                   bb_file_entry* out, uint32_t& n) {
    n = 0;
    // No row id exceeds int64: a larger cursor cannot have a successor.
    if (afterFileId > static_cast<uint64_t>(INT64_MAX)) return true;
    static const char kSql[] =
        "SELECT id, name, path, size_bytes, confidence, extension, category "
        "FROM files WHERE scan_id = ? AND id > ? ORDER BY id LIMIT ?;";
    sqlite3_stmt* stmt = nullptr;
    if (sqlite3_prepare_v2(db, kSql, -1, &stmt, nullptr) != SQLITE_OK) {
        setError(std::string("bb_query_files: ") + sqlite3_errmsg(db));
        sqlite3_finalize(stmt);
        return false;
    }
    sqlite3_bind_int64(stmt, 1, scanId);
    sqlite3_bind_int64(stmt, 2, static_cast<sqlite3_int64>(afterFileId));
    sqlite3_bind_int64(stmt, 3, limit);
    int rc = SQLITE_DONE;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        byteback::FileRecord rec;
        rec.id = sqlite3_column_int64(stmt, 0);
        rec.name = columnText(stmt, 1);
        rec.path = columnText(stmt, 2);
        rec.sizeBytes = static_cast<uint64_t>(sqlite3_column_int64(stmt, 3));
        rec.confidence = sqlite3_column_int(stmt, 4);
        rec.extension = columnText(stmt, 5);
        rec.category = columnText(stmt, 6);
        out[n] = bb_file_entry{};
        marshalEntry(out[n], rec);
        out[n].file_id = static_cast<uint64_t>(rec.id);
        ++n;
    }
    if (rc != SQLITE_DONE) setError(std::string("bb_query_files: ") + sqlite3_errmsg(db));
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE;
}

std::string escapeLikeLiteral(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 4);
    for (unsigned char c : s) {
        if (c == '\\' || c == '%' || c == '_') out.push_back('\\');
        out.push_back(static_cast<char>(std::tolower(c)));
    }
    return out;
}

const char* whitelistedOrderSql(const char* key) {
    if (!key || !*key) return "id ASC";
    const std::string k(key);
    if (k == "confidence_desc") return "confidence DESC, id ASC";
    if (k == "confidence_asc")  return "confidence ASC, id ASC";
    if (k == "size_desc")       return "size_bytes DESC, id ASC";
    if (k == "size_asc")        return "size_bytes ASC, id ASC";
    if (k == "name_asc")        return "name COLLATE NOCASE ASC, id ASC";
    if (k == "name_desc")       return "name COLLATE NOCASE DESC, id ASC";
    if (k == "path_asc")        return "path COLLATE NOCASE ASC, id ASC";
    if (k == "path_desc")       return "path COLLATE NOCASE DESC, id ASC";
    if (k == "date_desc")       return "CASE WHEN modified_at > created_at THEN modified_at ELSE created_at END DESC, id ASC";
    if (k == "date_asc")        return "CASE WHEN modified_at > created_at THEN modified_at ELSE created_at END ASC, id ASC";
    return "id ASC";
}

// Splits a comma-separated extension list into lowercase dotless tokens.
// Shared by appendExFilterSql (placeholder count) and bindExFilter (values) —
// both must iterate the exact same sequence.
std::vector<std::string> splitExtensionTokens(const char* csv) {
    std::vector<std::string> out;
    if (!csv) return out;
    std::string cur;
    auto flush = [&]() {
        while (!cur.empty() && cur.front() == '.') cur.erase(cur.begin());
        std::string low;
        for (unsigned char c : cur) {
            if (!std::isspace(c)) low.push_back(static_cast<char>(std::tolower(c)));
        }
        if (!low.empty() && std::find(out.begin(), out.end(), low) == out.end()) {
            out.push_back(low);
        }
        cur.clear();
    };
    for (const char* p = csv; *p != '\0'; ++p) {
        if (*p == ',') flush(); else cur.push_back(*p);
    }
    flush();
    return out;
}

// Extract FTS5 prefix tokens (>=2 alphanumeric/UTF-8 chars) and report whether
// the raw query also contains punctuation that needs a secondary LIKE check.
struct QueryPlan {
    std::string ftsMatch;
    bool needLikeCheck = false;
};

QueryPlan buildQueryPlan(const char* query) {
    QueryPlan plan;
    if (!query || query[0] == '\0') return plan;
    std::vector<std::string> tokens;
    std::string cur;
    auto flush = [&]() {
        if (cur.size() >= 2) tokens.push_back(cur);
        else if (!cur.empty()) plan.needLikeCheck = true;
        cur.clear();
    };
    for (const unsigned char* p = reinterpret_cast<const unsigned char*>(query); *p != 0; ++p) {
        const unsigned char c = *p;
        if (std::isalnum(c) || c >= 0x80) {
            cur.push_back(static_cast<char>(c));
        } else if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '_' || c == '-') {
            flush();
            if (c == '_' || c == '-') plan.needLikeCheck = true;
        } else {
            flush();
            plan.needLikeCheck = true;
        }
    }
    flush();
    if (tokens.empty()) {
        plan.needLikeCheck = true;
        return plan;
    }
    for (size_t i = 0; i < tokens.size(); ++i) {
        if (i > 0) plan.ftsMatch += " AND ";
        plan.ftsMatch += "\"";
        for (char c : tokens[i]) {
            if (c == '"') plan.ftsMatch += "\"\"";
            else plan.ftsMatch.push_back(c);
        }
        plan.ftsMatch += "\"*";
    }
    return plan;
}

std::string normalizeFolderFilter(const char* raw) {
    if (!raw || raw[0] == '\0') return "";
    std::string pfx = raw;
    for (char& c : pfx) if (c == '\\') c = '/';
    while (!pfx.empty() && pfx.front() == '/') pfx.erase(pfx.begin());
    while (!pfx.empty() && pfx.back() == '/') pfx.pop_back();
    if (pfx.empty()) return "/";
    return "/" + pfx;
}

void appendExFilterSql(std::string& sql, const bb_file_filter* f) {
    if (!f || f->include_duplicates == 0) {
        sql += " AND source != 'carver_duplicate'";
    }
    sql += " AND source NOT IN (";
    sql += byteback::discoverySourcesSqlInList();
    sql += ")";
    if (!f) return;
    if (f->status == BB_STATUS_DELETED) {
        sql += " AND status = 0 AND source NOT LIKE 'carver%' AND source != 'video_reconstructed'";
    } else if (f->status == BB_STATUS_EXISTING) {
        sql += " AND status = 1";
    } else if (f->status == BB_STATUS_RECONSTRUCTED) {
        sql += " AND (source LIKE 'carver%' OR source = 'video_reconstructed')";
    }
    if (f->category && f->category[0] != '\0') {
        if (std::strcmp(f->category, "Other") == 0) {
            sql += " AND COALESCE(category, '') NOT IN ('Image','Document','Video','Audio','Archive')";
        } else {
            sql += " AND category = ?";
        }
    }
    if (f->query && f->query[0] != '\0') {
        const QueryPlan qp = buildQueryPlan(f->query);
        if (!qp.ftsMatch.empty()) {
            sql += " AND id IN (SELECT rowid FROM files_fts WHERE files_fts MATCH ?)";
        }
        if (qp.needLikeCheck) {
            sql += " AND (LOWER(name) LIKE ? ESCAPE '\\' OR LOWER(path) LIKE ? ESCAPE '\\')";
        }
    }
    if (f->size_min > 0) sql += " AND size_bytes >= ?";
    if (f->size_max > 0) sql += " AND size_bytes <= ?";
    if (f->date_from > 0) sql += " AND CASE WHEN modified_at > 0 THEN modified_at ELSE created_at END >= ?";
    if (f->date_to > 0) sql += " AND CASE WHEN modified_at > 0 THEN modified_at ELSE created_at END <= ?";
    if (f->folder_prefix && f->folder_prefix[0] != '\0') {
        const std::string norm = normalizeFolderFilter(f->folder_prefix);
        if (norm != "/") {
            // B-tree range scan on idx_files_scan_parent_dir(scan_id, parent_dir COLLATE NOCASE).
            sql += " AND (parent_dir = ? COLLATE NOCASE "
                   "OR (parent_dir >= ? COLLATE NOCASE AND parent_dir < ? COLLATE NOCASE))";
        }
    }
    const auto extTokens = splitExtensionTokens(f->extensions);
    if (!extTokens.empty()) {
        // Uses idx_files_scan_ext(scan_id, extension COLLATE NOCASE) directly without LOWER().
        sql += " AND extension COLLATE NOCASE IN (";
        for (size_t i = 0; i < extTokens.size(); ++i) {
            sql += (i == 0) ? "?" : ",?";
        }
        sql += ")";
    }
}

void bindExFilter(sqlite3_stmt* stmt, int& bind, const bb_file_filter* f) {
    if (!f) return;
    if (f->category && f->category[0] != '\0' && std::strcmp(f->category, "Other") != 0) {
        sqlite3_bind_text(stmt, bind++, f->category, -1, SQLITE_TRANSIENT);
    }
    if (f->query && f->query[0] != '\0') {
        const QueryPlan qp = buildQueryPlan(f->query);
        if (!qp.ftsMatch.empty()) {
            sqlite3_bind_text(stmt, bind++, qp.ftsMatch.c_str(), -1, SQLITE_TRANSIENT);
        }
        if (qp.needLikeCheck) {
            const std::string pat = "%" + escapeLikeLiteral(f->query) + "%";
            sqlite3_bind_text(stmt, bind++, pat.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, bind++, pat.c_str(), -1, SQLITE_TRANSIENT);
        }
    }
    if (f->size_min > 0) sqlite3_bind_int64(stmt, bind++, static_cast<sqlite3_int64>(f->size_min));
    if (f->size_max > 0) sqlite3_bind_int64(stmt, bind++, static_cast<sqlite3_int64>(f->size_max));
    if (f->date_from > 0) sqlite3_bind_int64(stmt, bind++, static_cast<sqlite3_int64>(f->date_from));
    if (f->date_to > 0) sqlite3_bind_int64(stmt, bind++, static_cast<sqlite3_int64>(f->date_to));
    if (f->folder_prefix && f->folder_prefix[0] != '\0') {
        const std::string norm = normalizeFolderFilter(f->folder_prefix);
        if (norm != "/") {
            const std::string lo = norm + "/";
            const std::string hi = norm + "0"; // ASCII '0' == '/' + 1
            sqlite3_bind_text(stmt, bind++, norm.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, bind++, lo.c_str(), -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, bind++, hi.c_str(), -1, SQLITE_TRANSIENT);
        }
    }
    for (const auto& token : splitExtensionTokens(f->extensions)) {
        sqlite3_bind_text(stmt, bind++, token.c_str(), -1, SQLITE_TRANSIENT);
    }
}

template <typename Fn>
int runReadOnlyQuery(bb_scan_session* s, const char* fnName, uint32_t* generation, Fn&& body) {
    if (!s || !generation) {
        setError(std::string(fnName) + ": null argument");
        return -1;
    }
    if (s->state.load(std::memory_order_acquire) == bb_scan_session::StateCreated) {
        setError(std::string(fnName) + ": no scan has started on this session");
        return -1;
    }
    std::lock_guard<std::mutex> lock(s->queryMu);
    if (!s->queryDb) {
        if (sqlite3_open_v2(s->dbPath.c_str(), &s->queryDb,
                            SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nullptr) != SQLITE_OK) {
            sqlite3_close(s->queryDb);
            s->queryDb = nullptr;
            setError(std::string(fnName) + ": cannot open scan database: " + s->dbPath);
            return -1;
        }
        sqlite3_busy_timeout(s->queryDb, byteback::kScanDbBusyTimeoutMs);
        sqlite3_create_function(
            s->queryDb, "bb_is_nsrl_md5", 1, SQLITE_UTF8, nullptr,
            [](sqlite3_context* ctx, int argc, sqlite3_value** argv) {
                if (argc != 1 || sqlite3_value_type(argv[0]) != SQLITE_TEXT) {
                    sqlite3_result_int(ctx, 0);
                    return;
                }
                const char* txt = reinterpret_cast<const char*>(sqlite3_value_text(argv[0]));
                const int len = sqlite3_value_bytes(argv[0]);
                const bool hit = txt && len == 32 &&
                                 byteback::api::isNsrlKnownMd5(txt, static_cast<size_t>(len));
                sqlite3_result_int(ctx, hit ? 1 : 0);
            },
            nullptr, nullptr);
    }
    for (int attempt = 0; attempt < 3; ++attempt) {
        const uint32_t before = s->resultsGeneration.load();
        if (!body(s->queryDb, s->scanId)) return -1;
        if (s->resultsGeneration.load() == before) {
            if (s->resetFailed.load()) {
                setError(std::string(fnName) + ": results could not be reset; the scan stopped");
                return -1;
            }
            *generation = before;
            return 0;
        }
    }
    setError(std::string(fnName) + ": results generation changed during read; retry");
    return -1;
}

void fireResults(bb_scan_session* s, const bb_file_entry* batch, uint32_t count) {
    if (!s->resCb) return;
    try {
        s->resCb(batch, count, s->user);
    } catch (...) {
        // A throwing user callback must not corrupt scan state; the scan db
        // rows are already written independently of callback delivery.
    }
}

void fireProgress(bb_scan_session* s, const bb_scan_progress& p) {
    if (!s->progCb) return;
    try {
        s->progCb(&p, s->user);
    } catch (...) {
    }
}

void fireEvent(bb_scan_session* s, bb_scan_event_kind kind, const char* error) {
    if (!s->eventCb) return;
    try {
        s->eventCb(kind, error ? error : "", s->user);
    } catch (...) {
    }
}

// ---- scan db batching (mirror of bridge_scan.cpp flush helpers) ----

void flushResultBatch(bb_scan_session* s);

bool flushFiles(bb_scan_session* s) {
    if (s->fileBuffer.empty()) return true;
    const size_t count = s->fileBuffer.size();
    if (!s->store.insertFilesBatch(s->scanId, s->fileBuffer)) {
        s->dbFlushFailed.store(true);
        return false;
    }
    s->fileBuffer.clear();
    if (s->pendingEntries.empty()) return true;

    // The rows exist now, so their ids can zip onto the staged entries:
    // bb_file_entry.file_id is the scan-db row id, the recovery identity.
    // id order is insertion order (AUTOINCREMENT), so the positional zip is
    // exact. A count mismatch means the db contract broke — fail the scan
    // rather than stream entries whose ids recover the wrong file.
    const std::vector<int64_t> ids = s->store.getFileIdsAfter(s->scanId, s->lastFileRowId);
    if (ids.size() != count) {
        s->dbFlushFailed.store(true);
        return false;
    }
    s->lastFileRowId = ids.back();
    for (size_t i = 0; i < count; ++i) {
        bb_file_entry entry = s->pendingEntries[i];
        entry.file_id = static_cast<uint64_t>(ids[i]);
        s->resultBatch.push_back(entry);
        if (s->resultBatch.size() >= 64) flushResultBatch(s);
    }
    s->pendingEntries.clear();
    return true;
}

bool flushTimeline(bb_scan_session* s) {
    if (s->timelineBuffer.empty()) return true;
    if (!s->store.appendTimelineEventsBatch(s->scanId, s->timelineBuffer)) {
        s->dbFlushFailed.store(true);
        return false;
    }
    s->timelineBuffer.clear();
    return true;
}

void flushResultBatch(bb_scan_session* s) {
    if (s->resultBatch.empty()) return;
    // The payload array is engine-owned for the duration of the callback;
    // fireResults copies nothing but the contract only covers the call.
    fireResults(s, s->resultBatch.data(), static_cast<uint32_t>(s->resultBatch.size()));
    s->resultBatch.clear();
}

// The stored checkpoint must never be ahead of the stored records: rows
// still buffered when the scan stops would be skipped by a resume.
void writeCheckpoint(bb_scan_session* s, bool force) {
    const auto now = std::chrono::steady_clock::now();
    if (!force && now - s->lastCheckpointWrite < std::chrono::seconds(1)) return;
    if (!flushFiles(s) || !flushTimeline(s)) {
        s->coordinator.requestStop();
        return;
    }
    if (!s->checkpointPending.exchange(false)) return;
    s->lastCheckpointWrite = now;
    s->store.updateScanCheckpoint(s->scanId, s->checkpointMeta.load(), s->checkpointCarve.load());
}

// ---- engine callback wiring (all run on the scan thread) ----

void scanFileFound(bb_scan_session* s, const byteback::FileRecord& fr) {
    if (s->clearRecordsOnFirstFile.exchange(false)) {
        // Metadata-incomplete resume re-walks the tables: the old generation's
        // rows are cleared here and everything re-streams with new rowids.
        // RESET tells the consumer to drop every entry streamed so far —
        // the re-stream is a replacement, so nothing is ever duplicated in
        // consumer state (I2), and the old ids die with their rows.
        //
        // Generation guard (N2): the watermark and the row clear are atomic
        // against recovery resolution through resolveMu, and RESET fires only
        // after the boundary is in place — so no recovery call that races the
        // reset can resolve pre-reset rows: resolution either completed before
        // the clear (the consumer could not yet know the ids were dead) or it
        // starts after and fails the generation check. The watermark is the
        // zipped-id high-watermark: every scan-row id this generation exposed
        // is at or below it, and AUTOINCREMENT guarantees every replacement id
        // is above it.
        bool cleared = false;
        {
            std::lock_guard<std::mutex> lock(s->resolveMu);
            s->resetWatermark = static_cast<uint64_t>(s->lastFileRowId);
            cleared = s->store.clearScanRecords(s->scanId);
        }
        // Bumped after the clear commits and before RESET fires: a query that
        // reads the new generation can only see the cleared rows. A failed
        // clear still bumps, but resetFailed is set first, so no page is served
        // under a generation whose clear did not complete.
        if (!cleared) s->resetFailed.store(true);
        s->filesFound.store(0);
        s->resultsGeneration.fetch_add(1);
        fireEvent(s, BB_SCAN_EVENT_RESET, "");
        if (!cleared) {
            s->dbFlushFailed.store(true);
            s->coordinator.requestStop();
            return;
        }
    }
    // USN journal records are timeline events, not files; logfile hints are
    // discovery noise. Routing mirrors the bridge exactly.
    if (fr.source == "usn_journal") {
        byteback::TimelineEvent ev;
        ev.scanId = s->scanId;
        ev.timestamp = fr.createdAt;
        ev.mftRef = fr.parentId > 0 ? static_cast<uint64_t>(fr.parentId) : 0;
        ev.source = "usn_journal";
        ev.fileName = fr.name;
        const uint32_t reason = static_cast<uint32_t>(fr.status);
        if (reason & 0x00000002)      ev.eventType = "delete";
        else if (reason & 0x00010000) ev.eventType = "rename_old";
        else if (reason & 0x00020000) ev.eventType = "rename_new";
        else if (reason & 0x00000010) ev.eventType = "truncate";
        else if (reason & 0x00000008) ev.eventType = "extend";
        else if (reason & 0x00000004) ev.eventType = "overwrite";
        else if (reason & 0x00000001) ev.eventType = "create";
        else                          ev.eventType = "touch";
        s->timelineBuffer.push_back(std::move(ev));
        if (s->timelineBuffer.size() >= 500 && !flushTimeline(s)) {
            s->coordinator.requestStop();
        }
        return;
    }
    if (fr.source == "ntfs_logfile" || fr.source == "ntfs_logfile_restart") {
        return;
    }

    // A resumed carve re-reads the span behind its checkpoint: files found
    // again must not double-enter results or the db.
    if (s->dedup.isStoredCarve(fr)) return;

    byteback::FileRecord out = fr;
    s->dedup.observe(out);
    s->dedup.markDuplicate(out);

    s->fileBuffer.push_back(out);
    s->filesFound.fetch_add(1, std::memory_order_relaxed);

    if (s->resCb) {
        // Stage, don't stream: the entry's file_id is its scan-db rowid,
        // which does not exist until the rows flush. The zip happens in
        // flushFiles.
        bb_file_entry entry{};
        marshalEntry(entry, out);
        s->pendingEntries.push_back(entry);
    }

    // The flush must follow entry staging: flushFiles zips one pending entry
    // per buffered file, so a flush firing before this file's entry is
    // staged (exactly the 500th-file boundary) would index past the end of
    // pendingEntries.
    if (s->fileBuffer.size() >= 500 && !flushFiles(s)) {
        s->coordinator.requestStop();
        return;
    }
}

void scanProgress(bb_scan_session* s, uint64_t current, uint64_t total) {
    s->lastScanned.store(current, std::memory_order_relaxed);
    const auto now = std::chrono::steady_clock::now();
    if (total > 0 && !s->totalSectorsSet) {
        s->totalSectorsSet = true;
        s->store.setScanTotalSectors(s->scanId, total);
    }
    if (current == total ||
        now - s->lastDbProgress >= std::chrono::milliseconds(500)) {
        s->store.updateScanProgress(s->scanId, current);
        s->lastDbProgress = now;
    }

    // Caller-visible progress is throttled like the bridge UI feed; the
    // completion tick (current == total) is never dropped.
    if (!s->progCb) return;
    if (current != total && now - s->lastProgCb < std::chrono::milliseconds(250)) return;
    s->lastProgCb = now;

    bb_scan_progress p{};
    p.bytes_scanned = current * s->sectorSize;
    p.bytes_total = total * s->sectorSize;
    p.files_found = s->filesFound.load(std::memory_order_relaxed);
    fireProgress(s, p);
}

void scanCheckpoint(bb_scan_session* s, bool metadataComplete, uint64_t carveResumeSector) {
    const bool metaChanged = s->checkpointMeta.exchange(metadataComplete) != metadataComplete;
    s->checkpointCarve.store(carveResumeSector);
    s->checkpointPending.store(true);
    writeCheckpoint(s, metaChanged);
}

void releaseScanSlot(bb_scan_session* s) {
    if (s->holdsScanSlot.exchange(false)) {
        g_facadeScanActive.store(false, std::memory_order_release);
    }
}

void scanFinished(bb_scan_session* s, int status) {
    if (!flushFiles(s) || !flushTimeline(s)) status = 3;
    if (s->dbFlushFailed.load(std::memory_order_relaxed)) status = 3;
    if (s->coordinator.phaseState().carveInitFailed.load(std::memory_order_relaxed)) status = 3;
    if (status != 3 && s->checkpointPending.exchange(false)) {
        s->store.updateScanCheckpoint(s->scanId, s->checkpointMeta.load(), s->checkpointCarve.load());
    }
    s->store.updateScanProgress(s->scanId, s->lastScanned.load(std::memory_order_relaxed));

    // Every remaining record reaches the caller before the session flips
    // terminal, so resume/destroy can never strand undelivered results.
    flushResultBatch(s);

    // status: 1=complete 2=stopped 3=failed. A pause-requested stop mirrors
    // bridge_scan.cpp flushScanToDb exactly: stopped mid-scan — after first
    // progress, before the last sector — is paused(4) for ANY scan type,
    // quick included (the bridge then rejects the quick-scan resume; so does
    // bb_scan_resume). bb_scan_cancel stays terminal at stopped(2): it is a
    // facade-only concept with no bridge equivalent, and cancel wins over an
    // in-flight pause because it is the terminal intent.
    int dbStatus = status;
    if (status == 2) {
        const uint64_t scanned = s->lastScanned.load(std::memory_order_relaxed);
        const uint64_t total = s->store.getScanState(s->scanId).totalSectors;
        if (s->pauseRequested.load() && !s->cancelRequested.load() &&
            total > 0 && scanned > 0 && scanned < total) {
            dbStatus = 4;
        }
    }
    s->store.completeScan(s->scanId, dbStatus);
    // I5-lite: lifecycle audit parity with the bridge — the scan's terminal
    // transition is a forensic event. Per-db binding: the session's own
    // keyed logger, so the event lands in this scan db's chain regardless of
    // what other sessions do (N1).
    s->auditLogger->LogEvent(
        "SCAN_END | scanId=" + std::to_string(s->scanId) + " | status=" + std::to_string(dbStatus));

    // PAUSED is special: publishing StatePaused before the event would let
    // bb_scan_cancel emit STOPPED concurrently with — or even before — the
    // PAUSED callback. Emit PAUSED while the session is still running, then
    // linearize the final state against cancel. A cancel that landed during
    // pause finalization is converted here and emitted by this same worker
    // after PAUSED, preserving one serialized lifecycle order.
    if (dbStatus == 4) {
        fireEvent(s, BB_SCAN_EVENT_PAUSED, "");
        bool cancelAfterPause = false;
        bool validTransition = false;
        {
            std::lock_guard<std::mutex> lock(s->lifecycleMu);
            // A live scan leg can finish only from Running. Paused ->
            // Finished belongs to the synchronous paused-cancel path, never
            // to this worker; validating that inside lifecycleMu keeps the
            // worker transition single-owner even if a future control path
            // is added.
            if (s->state.load(std::memory_order_acquire) == bb_scan_session::StateRunning) {
                cancelAfterPause = s->cancelRequested.load(std::memory_order_acquire);
                s->state.store(cancelAfterPause ? bb_scan_session::StateFinished
                                                : bb_scan_session::StatePaused,
                               std::memory_order_release);
                validTransition = true;
            }
        }
        if (!validTransition) {
            releaseScanSlot(s);
            return;
        }
        if (cancelAfterPause) {
            s->store.completeScan(s->scanId, 2);
            // SCAN_END status=4 was already chained above; the conversion to
            // stopped(2) is a separate terminal transition and is chained as
            // such, so the forensic log represents the cancelled end state.
            s->auditLogger->LogEvent(
                "SCAN_CANCEL | scanId=" + std::to_string(s->scanId) + " | status=2");
            fireEvent(s, BB_SCAN_EVENT_STOPPED, "");
        }
    } else {
        // Terminal states are safe to publish before their event: no later
        // non-terminal lifecycle event exists for these outcomes, and every
        // result batch has already been delivered above.
        bool validTransition = false;
        {
            std::lock_guard<std::mutex> lock(s->lifecycleMu);
            if (s->state.load(std::memory_order_acquire) == bb_scan_session::StateRunning) {
                s->state.store(bb_scan_session::StateFinished, std::memory_order_release);
                validTransition = true;
            }
        }
        if (!validTransition) {
            releaseScanSlot(s);
            return;
        }
        switch (dbStatus) {
        case 1: fireEvent(s, BB_SCAN_EVENT_COMPLETED, ""); break;
        case 2: fireEvent(s, BB_SCAN_EVENT_STOPPED, ""); break;
        default:
            fireEvent(s, BB_SCAN_EVENT_FAILED,
                      s->dbFlushFailed.load(std::memory_order_relaxed)
                          ? "scan database write failed" : "scan failed");
            break;
        }
    }

    // The scan thread of this leg is done — paused or terminal alike — so
    // the global scan slot frees here, mirroring the bridge releasing its
    // heavy op when a stopped scan tears down. bb_scan_resume re-acquires.
    releaseScanSlot(s);
}

// Opens the source and unlocks it with the session's secret. The unlocked reader
// stays on the session for the legs, recovery and previews. Returns false, with
// the facade error set, when the secret is wrong or the source does not match.
bool unlockSession(bb_scan_session* s) {
    auto reader = std::make_shared<byteback::DiskReader>();
    std::string err;
    bool opened = false;
    if (s->raid) {
        reader->setRaidBackend(s->raid);
        opened = true;
    } else {
        byteback::ScanTarget target;
        std::string drivePath;
        int driveIndex = 0;
        if (!byteback::api::resolveSource(s->sourceId, drivePath, target, driveIndex)) {
            setError("bb_scan_start: invalid source id: " + s->sourceId);
            return false;
        }
        opened = !target.imagePath.empty() ? reader->attachEvidenceImage(target.imagePath, &err)
                                           : reader->openDrive(driveIndex);
    }
    if (!opened) {
        setError("bb_scan_start: cannot open the source to unlock it");
        return false;
    }
    const uint32_t ss = reader->getSectorSize() ? reader->getSectorSize() : 512u;
    // Public facade partition offsets/sizes (bb_scan_options_ex) are in 512-byte sectors.
    const uint64_t volumeOffsetBytes =
        (s->partitionStartSector > 0 && static_cast<uint64_t>(s->partitionStartSector) <= UINT64_MAX / 512ull)
            ? static_cast<uint64_t>(s->partitionStartSector) * 512ull
            : 0ull;
    auto scrubSecret = [&]() {
        if (!s->unlockSecret.empty()) {
            volatile char* p = &s->unlockSecret[0];
            for (size_t i = 0; i < s->unlockSecret.size(); ++i) p[i] = 0;
            s->unlockSecret.clear();
        }
    };
    auto configurePayloadScan = [&](uint64_t payloadOffsetBytes, uint64_t payloadSizeBytes) {
        s->unlockPayloadSector = static_cast<int64_t>(payloadOffsetBytes / ss);
        const uint64_t partSizeBytes =
            (s->partitionSizeSectors <= UINT64_MAX / 512ull)
                ? s->partitionSizeSectors * 512ull
                : UINT64_MAX;
        uint64_t endBytes = reader->getDiskSize();
        if (s->partitionStartSector >= 0 && s->partitionSizeSectors > 0) {
            const uint64_t partEnd =
                (volumeOffsetBytes <= UINT64_MAX - partSizeBytes)
                    ? (volumeOffsetBytes + partSizeBytes)
                    : UINT64_MAX;
            endBytes = std::min<uint64_t>(reader->getDiskSize(), partEnd);
        }
        if (payloadSizeBytes != 0 && payloadOffsetBytes <= UINT64_MAX - payloadSizeBytes) {
            endBytes = std::min<uint64_t>(endBytes, payloadOffsetBytes + payloadSizeBytes);
        }
        s->unlockSizeSectors =
            endBytes > payloadOffsetBytes ? (endBytes - payloadOffsetBytes) / ss : 0;
    };
    auto scrubVec = [](std::vector<uint8_t>& v) {
        if (!v.empty()) {
            volatile uint8_t* p = v.data();
            for (size_t i = 0; i < v.size(); ++i) p[i] = 0;
            v.clear();
        }
    };
    if (s->unlockKind == BB_UNLOCK_LUKS1) {
        byteback::LuksUnlockResult unlocked =
            byteback::unlockLuks1WithPassword(*reader, s->unlockSecret, volumeOffsetBytes);
        const bool applied = unlocked.success && byteback::applyLuksMasterKey(*reader, unlocked);
        scrubVec(unlocked.masterKey);
        if (!applied) {
            scrubSecret();
            setError("bb_scan_start: could not unlock the volume: check the passphrase");
            return false;
        }
        configurePayloadScan(unlocked.payloadOffsetBytes, 0);
    } else if (s->unlockKind == BB_UNLOCK_LUKS2) {
        byteback::LuksUnlockResult unlocked =
            byteback::unlockLuks2WithPassword(*reader, s->unlockSecret, volumeOffsetBytes);
        const bool applied = unlocked.success && byteback::applyLuksMasterKey(*reader, unlocked);
        scrubVec(unlocked.masterKey);
        if (!applied) {
            scrubSecret();
            setError("bb_scan_start: could not unlock the volume: check the passphrase");
            return false;
        }
        configurePayloadScan(unlocked.payloadOffsetBytes, 0);
    } else if (s->unlockKind == BB_UNLOCK_IOS_BACKUP) {
        // Encrypted iOS backups are decrypted inside the virtual ISO volume assembled at session creation.
        scrubSecret();
        return true;
    } else if (s->unlockKind == BB_UNLOCK_ZFS_NATIVE) {
        uint8_t dummySalt[8]{};
        byteback::zfs::ZfsCryptoKey testKey;
        if (!byteback::zfs::parseZfsSecretToKey(s->unlockSecret, dummySalt, testKey)) {
            scrubSecret();
            setError("bb_scan_start: invalid ZFS encryption passphrase or hex key");
            return false;
        }
        reader->setZfsSecret(s->unlockSecret);
        scrubSecret();
    } else if (s->unlockKind == BB_UNLOCK_ECRYPTFS) {
        // eCryptFS virtual volume is decrypted and assembled at session creation.
        scrubSecret();
        return true;
    } else if (s->unlockKind == BB_UNLOCK_WD_BRIDGE) {
        auto unlocked = byteback::wd_bridge::unlockWdBridge(*reader, s->unlockSecret);
        const bool applied = unlocked.success && byteback::wd_bridge::applyWdBridgeKey(*reader, unlocked);
        scrubVec(unlocked.dek);
        if (!applied) {
            scrubSecret();
            setError("bb_scan_start: could not unlock WD hardware bridge volume: " + unlocked.error);
            return false;
        }
        scrubSecret();
    } else if (s->unlockKind == BB_UNLOCK_VERACRYPT) {
        byteback::VeraCryptUnlockResult unlocked =
            byteback::unlockVeraCryptWithPassword(*reader, s->unlockSecret, volumeOffsetBytes);
        const bool applied = unlocked.success && byteback::applyVeraCryptMasterKey(*reader, unlocked);
        scrubVec(unlocked.masterKey);
        if (!applied) {
            scrubSecret();
            setError("bb_scan_start: could not unlock the volume: check the password");
            return false;
        }
        configurePayloadScan(unlocked.payloadOffsetBytes, unlocked.payloadSizeBytes);
    } else if (s->unlockKind == BB_UNLOCK_FILEVAULT2_PASSWORD) {
        uint8_t vek[32]{};
        const bool ok = byteback::unlockApfsContainerWithPassword(*reader, volumeOffsetBytes,
                                                                  s->unlockSecret.c_str(), vek) &&
                        reader->setApfsVek(vek);
        volatile uint8_t* vp = vek;
        for (size_t i = 0; i < sizeof(vek); ++i) vp[i] = 0;
        if (!ok) {
            scrubSecret();
            setError("bb_scan_start: could not unlock the volume: check the password or recovery key");
            return false;
        }
    } else {
        byteback::BitLockerUnlockResult unlocked;
        if (s->unlockKind == BB_UNLOCK_BITLOCKER_RECOVERY) {
            unlocked = byteback::unlockBitLockerWithRecoveryPassword(*reader, s->unlockSecret, volumeOffsetBytes);
        } else if (s->unlockKind == BB_UNLOCK_BITLOCKER_BEK) {
            unlocked = byteback::unlockBitLockerWithBekFile(*reader, s->unlockSecret, volumeOffsetBytes);
        } else if (s->unlockKind == BB_UNLOCK_BITLOCKER_CLEARKEY) {
            unlocked = byteback::unlockBitLockerWithClearKey(*reader, volumeOffsetBytes);
        } else {
            unlocked = byteback::unlockBitLockerWithPassword(*reader, s->unlockSecret, volumeOffsetBytes);
        }
        const bool applied = unlocked.success && byteback::applyBitLockerFvek(*reader, unlocked, volumeOffsetBytes);
        scrubVec(unlocked.fvek);
        if (!applied) {
            scrubSecret();
            setError("bb_scan_start: could not unlock the volume: check the password, recovery key, or .BEK file");
            return false;
        }
    }
    s->fvek = std::move(reader);
    scrubSecret();
    return true;
}

void startLeg(bb_scan_session* s, const std::string& drivePath, byteback::ScanTarget target,
              int resolvedDriveIndex = -1) {
    // A LUKS container is scanned as the partition its payload forms, so the
    // filesystem walk starts at the payload and reads through the unlocked key.
    if (s->unlockPayloadSector >= 0) {
        target.partitionStartSector = s->unlockPayloadSector;
        target.partitionSizeSectors = s->unlockSizeSectors;
    } else if (s->partitionStartSector >= 0) {
        // Facade partition_start_sector/size_sectors are in 512-byte sectors;
        // convert to the source's native sector size for ScanTarget (exact no-op on 512B).
        const uint64_t scale =
            (s->sectorSize >= 512u && (s->sectorSize % 512u) == 0u) ? (s->sectorSize / 512u) : 1u;
        target.partitionStartSector =
            static_cast<int64_t>(static_cast<uint64_t>(s->partitionStartSector) / scale);
        target.partitionSizeSectors =
            (s->partitionSizeSectors > 0)
                ? ((s->partitionSizeSectors + scale - 1u) / scale)
                : 0ull;
    }

    // Resolve physical drive index from resolvedDriveIndex, drivePath ("0", "1", or
    // "\\.\PhysicalDriveN"), or (on resume after RuntimeImageVolume wrapped s->raid)
    // from s->sourceId when targeting a physical drive.
    int physDriveIdx = -1;
    if (target.imagePath.empty() && target.volumePath.empty()) {
        if (resolvedDriveIndex >= 0) {
            physDriveIdx = resolvedDriveIndex;
        } else {
            physDriveIdx = byteback::api::parsePhysicalDriveIndexFromPath(drivePath);
            if (physDriveIdx < 0 && !byteback::api::isRaidSourceId(s->sourceId)) {
                byteback::ScanTarget origTarget;
                std::string origDrivePath;
                int origIdx = -1;
                if (byteback::api::resolveSource(s->sourceId, origDrivePath, origTarget, origIdx) &&
                    origTarget.imagePath.empty() && origIdx >= 0) {
                    physDriveIdx = origIdx;
                }
            }
        }
    }

    // Runtime On-the-Fly Imaging: wrap the target source in RuntimeImageVolume so
    // every sector read during this scan is cached once into the local sparse image.
    if (!s->runtimeImagePath.empty() && !s->raid) {
        auto srcReader = std::make_shared<byteback::DiskReader>();
        bool opened = false;
        if (!target.imagePath.empty()) {
            opened = srcReader->attachEvidenceImage(target.imagePath);
        } else if (!target.volumePath.empty()) {
            opened = srcReader->openVolumePath(target.volumePath);
        } else if (physDriveIdx >= 0) {
            opened = srcReader->openDrive(physDriveIdx);
        }
        if (opened) {
            try {
                s->raid = std::make_shared<byteback::RuntimeImageVolume>(srcReader, s->runtimeImagePath);
            } catch (...) {
                // Fall back to direct read if destination cache path cannot be created.
            }
        }
    }

    // Optional thermal auto-pause guard for physical drives during long scans
    // (optical CD-ROM indices >= 1000 do not expose SMART temperature).
    std::shared_ptr<byteback::ThermalGuard> thermalGuard;
    if (s->thermalMaxTempC > 0 && physDriveIdx >= 0 && physDriveIdx < 1000) {
        thermalGuard = std::make_shared<byteback::ThermalGuard>(s->thermalMaxTempC);
        thermalGuard->setDriveIndex(physDriveIdx);
    }

    auto onFileFound = [s](const byteback::FileRecord& fr) { scanFileFound(s, fr); };
    auto onProgress = [s, thermalGuard](uint64_t cur, uint64_t total) {
        if (!s->scanBadSectorsScratch.empty()) {
            std::lock_guard<std::mutex> lk(s->badSectorMu);
            s->badSectorLbas = s->scanBadSectorsScratch;
            s->badSectorCount = s->badSectorLbas.size();
        }
        scanProgress(s, cur, total);
        if (thermalGuard) {
            thermalGuard->waitIfOverheatedUntilCancelled(s->cancelRequested);
        }
    };
    auto onFinished = [s](int status) {
        if (!s->scanBadSectorsScratch.empty()) {
            std::lock_guard<std::mutex> lk(s->badSectorMu);
            s->badSectorLbas = s->scanBadSectorsScratch;
            s->badSectorCount = s->badSectorLbas.size();
        }
        scanFinished(s, status);
    };
    byteback::ScanCheckpointCallback onCheckpoint =
        [s](bool meta, uint64_t carve) { scanCheckpoint(s, meta, carve); };
    s->scanBadSectorsScratch.clear();
    // ScanCoordinator only mounts the VirtualVolume backend (including
    // RuntimeImageVolume) when drivePath == "raid".
    const std::string effectiveDrivePath = s->raid ? std::string("raid") : drivePath;
    s->coordinator.startScan(effectiveDrivePath, s->deep ? "deep" : "quick",
                             onFileFound, onProgress, &s->scanBadSectorsScratch, s->raid, onFinished,
                             s->fvek.get(), std::move(target), onCheckpoint);
}

} // namespace

namespace byteback::api {

namespace {

// ASCII case-insensitive prefix test — same discipline as asciiLower usage
// elsewhere in the facade.
bool startsWithNoCase(const std::string& s, const char* prefix) {
    for (size_t i = 0; prefix[i] != '\0'; ++i) {
        if (i >= s.size()) return false;
        if (asciiLower(s[i]) != asciiLower(prefix[i])) return false;
    }
    return true;
}

} // namespace

// See api_session.h for the contract comment. Device-namespace discipline
// (C1): the evidence guard's correctness depends on scan-source identity,
// not spelling. "\\?\PhysicalDriveN" is the extended-length alias of the
// same device object as "\\.\PhysicalDriveN" and scan-classifies as the
// drive. Every other NT device namespace form — GLOBALROOT, \Device\,
// \??\, volume-device spellings, malformed PhysicalDrive suffixes — is
// REJECTED outright: never image-classified, because image scans are
// exempt from the recovery overwrite guard and a device scan posing as an
// image scan makes overwriting evidence legal. Only regular-file spellings
// (plain paths, "\\?\X:\..." and "\\?\UNC\..." file forms) reach the image
// class; anything else carrying a device-namespace prefix fails closed.
//
// Slash normalization (C1 residual): Windows accepts forward slashes in
// these device namespace spellings — "//?/PhysicalDrive0", "//./PhysicalDrive0"
// and "//?/GLOBALROOT/Device/Harddisk0/DR0" resolve to the same device objects
// as their backslash forms (verified with read-only CreateFileW probes). The
// classification therefore runs on a slash-normalized copy. Normalization
// only ever ADDS device likeness, never removes it — every backslash form
// is already spelled with backslashes — so the compare can never turn a
// device spelling into a non-device one. The evidence-image path handed to
// the engine stays the caller's original spelling.
//
// The folding is Windows-only: slash folding is a Windows path-parser
// behavior, while on POSIX forward slashes are ordinary pathname bytes —
// "/Device/case.dd" or "//?/tmp/case.dd" are legitimate image files there
// and must not be rejected for merely LOOKING like a Windows device
// namespace. POSIX device evidence (/dev/...) is rejected separately in
// attachEvidenceImage, so nothing here weakens the POSIX boundary.
// A RAID set is a source id "raid:<image>|<image>|...". Only the scan path accepts
// it (resolveScanSource); every other facade call treats it as an unknown source.
constexpr const char kRaidPrefix[] = "raid:";
constexpr const char kLvmPrefix[] = "lvm:";
constexpr const char kLdmPrefix[] = "ldm:";
constexpr const char kRemotePrefix[] = "remote://";
constexpr const char kSsPrefix[] = "ss:";
constexpr const char kZfsPrefix[] = "zfs:";
constexpr const char kBtrfsPrefix[] = "btrfs:";
constexpr const char kVmfsPrefix[] = "vmfs:";
constexpr const char kLayeredPrefix[] = "layered:";
constexpr const char kRawVssPrefix[] = "rawvss:";
constexpr const char kIosBackupPrefix[] = "iosbackup:";
constexpr const char kAndroidPrefix[] = "android:";
constexpr const char kAndroidMtpPrefix[] = "android-mtp:";
constexpr const char kAndroidAbPrefix[] = "androidab:";
constexpr const char kEcryptFsPrefix[] = "ecryptfs:";
constexpr const char kFusionPrefix[] = "fusion:";
constexpr const char kLiveVssPrefix[] = "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy";

bool isLiveVssPath(const std::string& sourceId) {
    constexpr size_t n = sizeof(kLiveVssPrefix) - 1;
    if (sourceId.size() <= n || !startsWithNoCase(sourceId, kLiveVssPrefix)) return false;
    for (size_t i = n; i < sourceId.size(); ++i) {
        if (sourceId[i] < '0' || sourceId[i] > '9') return false;
    }
    return true;
}

class LiveVolumeAdapter final : public byteback::VirtualVolume {
public:
    LiveVolumeAdapter(std::shared_ptr<byteback::DiskReader> r, std::string key)
        : reader_(std::move(r)), key_(std::move(key)) {}
    std::vector<uint8_t> read(size_t offset, size_t len) const override {
        if (!reader_ || len == 0) return {};
        std::vector<uint8_t> out(len, 0);
        const auto rr = reader_->readBytes(static_cast<uint64_t>(offset),
                                           static_cast<uint32_t>(std::min<size_t>(len, UINT32_MAX)),
                                           out.data());
        if (!rr.success) return {};
        out.resize(rr.bytesRead);
        return out;
    }
    uint64_t capacity() const override { return reader_ ? reader_->getDiskSize() : 0; }
    std::string resumeKey() const override { return key_; }
private:
    std::shared_ptr<byteback::DiskReader> reader_;
    std::string key_;
};
// Paired remote agents: host:port -> pairing token, process memory only.
// Registered by bb_remote_probe on a successful handshake; never persisted.
std::mutex g_remotePairMu;
std::map<std::string, std::string> g_remotePairs;

void registerRemotePair(const std::string& host, uint16_t port, const std::string& token) {
    std::lock_guard<std::mutex> lk(g_remotePairMu);
    g_remotePairs[host + ":" + std::to_string(port)] = token;
}

bool lookupRemotePair(const std::string& host, uint16_t port, std::string& tokenOut) {
    std::lock_guard<std::mutex> lk(g_remotePairMu);
    const auto it = g_remotePairs.find(host + ":" + std::to_string(port));
    if (it == g_remotePairs.end()) return false;
    tokenOut = it->second;
    return true;
}

bool isRemoteSourceId(const std::string& sourceId) {
    return startsWithNoCase(sourceId, kRemotePrefix);
}

bool isRaidSourceId(const std::string& sourceId) {
    return isRemoteSourceId(sourceId) ||
           startsWithNoCase(sourceId, kRaidPrefix) ||
           startsWithNoCase(sourceId, kLvmPrefix) ||
           startsWithNoCase(sourceId, kLdmPrefix) ||
           startsWithNoCase(sourceId, kSsPrefix) ||
           startsWithNoCase(sourceId, kZfsPrefix) ||
           startsWithNoCase(sourceId, kBtrfsPrefix) ||
           startsWithNoCase(sourceId, kVmfsPrefix) ||
           startsWithNoCase(sourceId, kLayeredPrefix) ||
           startsWithNoCase(sourceId, kRawVssPrefix) ||
           startsWithNoCase(sourceId, kIosBackupPrefix) ||
           startsWithNoCase(sourceId, kAndroidPrefix) ||
           startsWithNoCase(sourceId, kAndroidMtpPrefix) ||
           startsWithNoCase(sourceId, kAndroidAbPrefix) ||
           startsWithNoCase(sourceId, kEcryptFsPrefix) ||
           startsWithNoCase(sourceId, kFusionPrefix) ||
           isLiveVssPath(sourceId);
}

bool resolveSource(const std::string& sourceId, std::string& drivePath,
                   byteback::ScanTarget& target, int& driveIndex) {
    if (isRaidSourceId(sourceId)) return false;
    const std::string normalizedUri = byteback::normalizeNetworkImageUri(sourceId);
    std::string norm = normalizedUri;
#ifdef _WIN32
    for (char& c : norm) {
        if (c == '/') c = '\\';
    }
#endif
    static const char kCdDosPrefix[] = "\\\\.\\CdRom";
    static const char kCdExtPrefix[] = "\\\\?\\CdRom";
    for (const char* prefix : {kCdDosPrefix, kCdExtPrefix}) {
        const size_t n = std::strlen(prefix);
        if (norm.size() > n && startsWithNoCase(norm, prefix)) {
            const auto cdIdx = byteback::parseDriveIndex(norm.substr(n));
            if (cdIdx && *cdIdx >= 0 && *cdIdx < 8) {
                driveIndex = 1000 + *cdIdx;
                drivePath = std::to_string(driveIndex);
                return true;
            }
            return false;
        }
    }
    static const char kDosPrefix[] = "\\\\.\\PhysicalDrive";
    static const char kExtPrefix[] = "\\\\?\\PhysicalDrive";
    std::string digits;
    bool driveSpelling = false;
    for (const char* prefix : {kDosPrefix, kExtPrefix}) {
        const size_t n = std::strlen(prefix);
        if (norm.size() > n && startsWithNoCase(norm, prefix)) {
            digits = norm.substr(n);
            driveSpelling = true;
            break;
        }
    }
    if (!driveSpelling) digits = norm; // bare-number convenience form
    if (const auto idx = byteback::parseDriveIndex(digits)) {
        drivePath = std::to_string(*idx);
        driveIndex = *idx;
        return true;
    }
    if (driveSpelling) return false; // PhysicalDrive spelling with junk suffix

    // Device namespace forms that are not regular files — fail closed.
    if (startsWithNoCase(norm, "\\\\?\\GLOBALROOT\\") ||
        startsWithNoCase(norm, "\\Device\\") ||
        startsWithNoCase(norm, "\\??\\") ||
        startsWithNoCase(norm, "\\\\?\\Volume{") ||
        startsWithNoCase(norm, "\\\\.\\Volume{") ||
        startsWithNoCase(norm, "\\\\.\\") ||
        startsWithNoCase(norm, "\\\\?\\")) {
        // The surviving "\\?\" cases after the drive-letter/UNC file forms
        // below are unknown namespace shapes — fail closed rather than guess.
        const bool fileForm =
            (norm.size() > 6 && startsWithNoCase(norm, "\\\\?\\") &&
             ((norm[4] >= 'A' && norm[4] <= 'Z') || (norm[4] >= 'a' && norm[4] <= 'z')) &&
             norm[5] == ':') ||
            startsWithNoCase(norm, "\\\\?\\UNC\\");
        if (!fileForm) return false;
    }
    target.imagePath = normalizedUri;
    drivePath = "image";
    driveIndex = byteback::kScanImageDriveIndex;
    return true;
}

PhysicalMediaIdentity capturePhysicalMediaIdentity(int driveIndex, byteback::DiskReader* reader) {
    PhysicalMediaIdentity identity;
    byteback::DiskReader enumeration;
    for (const byteback::DriveInfo& drive : enumeration.enumerateDrives()) {
        if (drive.index != driveIndex) continue;
        identity.captured = true;
        identity.model = drive.model;
        identity.serial = drive.serial;
        identity.sizeBytes = drive.sizeBytes;
        identity.sectorSize = drive.sectorSize;
        break;
    }
    if (reader != nullptr && reader->isOpen()) {
        identity.volumes = byteback::collectVolumeIdentities(*reader);
    }
    return identity;
}

bool physicalMediaIdentityMatches(const PhysicalMediaIdentity& original,
                                  const PhysicalMediaIdentity& current) {
    if (!original.captured || !current.captured) return false;
    if (original.model != current.model ||
        original.serial != current.serial ||
        original.sizeBytes != current.sizeBytes ||
        original.sectorSize != current.sectorSize) {
        return false;
    }

    // A non-empty device serial is the strong identity. Model+size equality
    // alone is not: two same-model drives can occupy the renumbered slot.
    if (!original.serial.empty()) return true;

    // Serial-less devices need a content-derived corroborator. Require an
    // exact boot serial plus volume-size overlap; if either side cannot
    // produce volume identities, the media is unverifiable and fails closed.
    if (original.volumes.empty() || current.volumes.empty()) return false;
    for (const byteback::VolumeIdentity& before : original.volumes) {
        for (const byteback::VolumeIdentity& now : current.volumes) {
            if (byteback::volumeIdentityMatches(before, now.serial, now.sizeBytes)) {
                return true;
            }
        }
    }
    return false;
}

bool verifySessionPhysicalMedia(const bb_scan_session& session, int driveIndex,
                                std::string& err) {
    byteback::DiskReader probe;
    if (!probe.openDrive(driveIndex)) {
        err = "cannot reopen positional scan source for media verification";
        return false;
    }
    const PhysicalMediaIdentity current = capturePhysicalMediaIdentity(driveIndex, &probe);
    if (!physicalMediaIdentityMatches(session.mediaIdentity, current)) {
        err = "physical media identity changed or is unverifiable";
        return false;
    }
    return true;
}

} // namespace byteback::api

namespace byteback::api {

static bool parseRaidLayout(std::string_view fields, size_t memberCount, byteback::RaidGeometry& geometry,
                            size_t* spanWidthOut = nullptr,
                            size_t* parityDelayOut = nullptr,
                            bool* reverseLayoutOut = nullptr) {
    const auto take = [&fields](std::string_view key, char delimiter, uint64_t& value) {
        if (fields.substr(0, key.size()) != key) return false;
        fields.remove_prefix(key.size());
        const size_t end = fields.find(delimiter);
        if (delimiter && end == std::string_view::npos) return false;
        const auto token = fields.substr(0, end);
        const auto parsed = std::from_chars(token.data(), token.data() + token.size(), value);
        if (parsed.ec != std::errc{} || parsed.ptr != token.data() + token.size()) return false;
        fields.remove_prefix(token.size() + (delimiter ? 1 : 0));
        return true;
    };
    uint64_t level, stripe, offset, algorithm;
    if (!take("level=", ';', level) || level > 10 ||
        !take("stripe=", ';', stripe) || stripe < 512 || stripe > 1024 * 1024 ||
        (stripe & (stripe - 1)) != 0 ||
        !take("offset=", ';', offset) || offset > UINT64_MAX / 512 ||
        !take("algorithm=", ';', algorithm) || algorithm > 3) return false;
    uint64_t spanWidth = 0;
    uint64_t parityDelay = 1;
    uint64_t reverseFlag = 0;
    for (;;) {
        if (fields.substr(0, 5) == "span=") {
            if (!take("span=", ';', spanWidth) || spanWidth < 3 || spanWidth > 32) return false;
        } else if (fields.substr(0, 6) == "delay=") {
            if (!take("delay=", ';', parityDelay) || parityDelay < 1 || parityDelay > 256) return false;
        } else if (fields.substr(0, 8) == "reverse=") {
            if (!take("reverse=", ';', reverseFlag) || reverseFlag > 1) return false;
        } else {
            break;
        }
    }
    if (parityDelayOut) *parityDelayOut = static_cast<size_t>(parityDelay);
    if (reverseLayoutOut) *reverseLayoutOut = (reverseFlag != 0);
    if (fields.substr(0, 6) != "order=") return false;
    fields.remove_prefix(6);
    if (memberCount > 64) return false;
    uint64_t used = 0;
    for (size_t i = 0; i < memberCount; ++i) {
        uint64_t slot;
        if (!take("", i + 1 < memberCount ? ',' : '\0', slot) ||
            slot >= memberCount || (used & (1ull << slot))) return false;
        used |= 1ull << slot;
        geometry.memberOrder.push_back(static_cast<size_t>(slot));
    }
    geometry.level = static_cast<byteback::RaidLevel>(level);
    geometry.blockSize = static_cast<size_t>(stripe);
    geometry.dataOffsetSectors = offset;
    geometry.raid5Algorithm = static_cast<byteback::raid_layout::Raid5Algorithm>(algorithm);
    if (spanWidthOut) *spanWidthOut = static_cast<size_t>(spanWidth);
    return true;
}

// Detects the layout of a RAID set's member images and builds the assembled volume.
// Members must be image files in this release; a physical drive is refused.
std::shared_ptr<byteback::VirtualVolume> assembleRaidSet(const std::string& sourceId, std::string& err) {
    if (!isRaidSourceId(sourceId)) {
        err = "not a RAID/LVM/LDM set: " + sourceId;
        return nullptr;
    }
    if (isRemoteSourceId(sourceId)) {
        byteback::remote::RemoteUri uri;
        if (!byteback::remote::parseRemoteUri(sourceId, uri)) {
            err = "malformed remote source id (want remote://host:port/diskN): " + sourceId;
            return nullptr;
        }
        std::string token;
        if (!lookupRemotePair(uri.host, uri.port, token)) {
            err = "remote agent not paired: connect with the pairing token first";
            return nullptr;
        }
        std::string openErr;
        auto vol = byteback::openRemoteVolume(uri.host, uri.port, uri.diskIndex, token, openErr);
        if (!vol) err = "remote open failed: " + openErr;
        return vol;
    }
    if (isLiveVssPath(sourceId)) {
        auto r = std::make_shared<byteback::DiskReader>();
        if (!r->openVolumePath(sourceId)) {
            err = "cannot open live VSS snapshot: " + sourceId;
            return nullptr;
        }
        return std::make_shared<LiveVolumeAdapter>(std::move(r), sourceId);
    }
    if (startsWithNoCase(sourceId, kIosBackupPrefix)) {
        const std::string dir = sourceId.substr(sizeof(kIosBackupPrefix) - 1);
        return byteback::assembleIosBackupVolume(dir, err);
    }
    if (startsWithNoCase(sourceId, kAndroidPrefix)) {
        const std::string body = sourceId.substr(sizeof(kAndroidPrefix) - 1);
        return byteback::assembleAndroidSourceVolume(body, err);
    }
    if (startsWithNoCase(sourceId, kAndroidMtpPrefix)) {
        const std::string rest = sourceId.substr(sizeof(kAndroidMtpPrefix) - 1);
        return byteback::assembleAndroidSourceVolume("mtp:" + rest, err);
    }
    if (startsWithNoCase(sourceId, kAndroidAbPrefix)) {
        std::string body = sourceId.substr(sizeof(kAndroidAbPrefix) - 1);
        std::string pwd;
        const size_t sep = body.find("|pass=");
        if (sep != std::string::npos) {
            pwd = body.substr(sep + 6);
            body.resize(sep);
        }
        return byteback::assembleAndroidAbVolume(body, pwd, err);
    }
    if (startsWithNoCase(sourceId, kRawVssPrefix)) {
        // Format: "rawvss:<volOff>:<storeGuidHex>|<baseSourceId>"
        const std::string rest = sourceId.substr(sizeof(kRawVssPrefix) - 1);
        const size_t bar = rest.find('|');
        const size_t colon = rest.find(':');
        if (bar == std::string::npos || colon == std::string::npos || colon >= bar) {
            err = "malformed rawvss source id (want rawvss:<volOff>:<guid>|<source>)";
            return nullptr;
        }
        uint64_t volOff = 0;
        const std::string offStr = rest.substr(0, colon);
        const auto parsed = std::from_chars(offStr.data(), offStr.data() + offStr.size(), volOff);
        if (parsed.ec != std::errc{} || parsed.ptr != offStr.data() + offStr.size()) {
            err = "invalid rawvss volume offset";
            return nullptr;
        }
        const std::string wantGuid = rest.substr(colon + 1, bar - colon - 1);
        const std::string baseSource = rest.substr(bar + 1);
        auto baseReader = std::make_shared<byteback::DiskReader>();
        bool opened = false;
        if (isRaidSourceId(baseSource)) {
            std::string subErr;
            auto subVol = assembleRaidSet(baseSource, subErr);
            if (subVol) {
                baseReader->setRaidBackend(std::move(subVol));
                opened = true;
            }
        } else {
            byteback::ScanTarget target;
            std::string drivePath;
            int driveIndex = 0;
            if (resolveSource(baseSource, drivePath, target, driveIndex)) {
                opened = !target.imagePath.empty() ? baseReader->attachEvidenceImage(target.imagePath)
                                                   : baseReader->openDrive(driveIndex);
            }
        }
        if (!opened) {
            err = "cannot open rawvss base source: " + baseSource;
            return nullptr;
        }
        const auto snaps = byteback::discoverRawVssSnapshots(*baseReader, volOff);
        for (const auto& sn : snaps) {
            if (sn.storeGuidHex == wantGuid) {
                const uint64_t volSz = sn.volumeSizeBytes > 0
                    ? sn.volumeSizeBytes
                    : (baseReader->getDiskSize() > volOff ? baseReader->getDiskSize() - volOff : 0);
                return std::make_shared<byteback::VssRawSnapshotVolume>(
                    std::move(baseReader), volOff, volSz, sn.blockOverlay);
            }
        }
        err = "rawvss snapshot guid not found: " + wantGuid;
        return nullptr;
    }
    if (startsWithNoCase(sourceId, kLayeredPrefix)) {
        // Format: "layered:level=<L>;stripe=<S>;offset=<O>;algorithm=<A>||<subUri0>||<subUri1>..."
        const std::string body = sourceId.substr(sizeof(kLayeredPrefix) - 1);
        std::vector<std::string> parts;
        for (size_t pos = 0;;) {
            const size_t sep = body.find("||", pos);
            parts.push_back(body.substr(pos, sep == std::string::npos ? std::string::npos : sep - pos));
            if (sep == std::string::npos) break;
            pos = sep + 2;
        }
        if (parts.size() < 3) {
            err = "layered RAID requires layout header and at least 2 sub-volumes";
            return nullptr;
        }
        const size_t subCount = parts.size() - 1;
        std::string layoutStr = parts[0];
        if (layoutStr.find("order=") == std::string::npos) {
            layoutStr += ";order=";
            for (size_t i = 0; i < subCount; ++i) {
                if (i) layoutStr += ",";
                layoutStr += std::to_string(i);
            }
        }
        byteback::RaidGeometry g;
        size_t spanW = 0;
        size_t parityDelay = 1;
        bool reverseLayout = false;
        if (!parseRaidLayout(layoutStr, subCount, g, &spanW, &parityDelay, &reverseLayout)) {
            err = "invalid layered RAID layout header";
            return nullptr;
        }
        std::vector<std::shared_ptr<byteback::VirtualVolume>> subs;
        subs.reserve(subCount);
        for (size_t i = 0; i < subCount; ++i) {
            const std::string& subUri = parts[1 + g.memberOrder[i]];
            std::string subErr;
            auto subVol = assembleRaidSet(subUri, subErr);
            if (!subVol) {
                err = "layered sub-volume failed: " + subErr;
                return nullptr;
            }
            subs.push_back(std::move(subVol));
        }
        try {
            auto layered = byteback::VirtualRaid::fromVirtualVolumes(
                g.level, std::move(subs), g.blockSize, g.dataOffsetSectors * 512, g.raid5Algorithm);
            if (spanW > 0) layered->setSpanWidth(spanW);
            if (parityDelay > 1) layered->setParityDelay(parityDelay);
            if (reverseLayout) layered->setReverseLayout(true);
            return layered;
        } catch (const std::exception& e) {
            err = std::string("layered RAID assembly failed: ") + e.what();
            return nullptr;
        }
    }
    if (startsWithNoCase(sourceId, kVmfsPrefix)) {
        const std::string memberList = sourceId.substr(sizeof(kVmfsPrefix) - 1);
        std::vector<std::string> paths;
        for (size_t start = 0;;) {
            const size_t bar = memberList.find('|', start);
            const std::string item = memberList.substr(start, bar == std::string::npos ? std::string::npos : bar - start);
            if (!item.empty()) paths.push_back(item);
            if (bar == std::string::npos) break;
            start = bar + 1;
        }
        return byteback::VmfsParser::assembleMultiExtent(paths, err);
    }
    if (startsWithNoCase(sourceId, kFusionPrefix)) {
        const std::string body = sourceId.substr(sizeof(kFusionPrefix) - 1);
        const size_t bar = body.find('|');
        if (bar == std::string::npos || bar == 0 || bar + 1 >= body.size()) {
            err = "Apple Fusion Drive requires fusion:<ssd_tier0>|<hdd_tier1>";
            return nullptr;
        }
        return byteback::assembleApfsFusionFromEvidencePaths(body.substr(0, bar), body.substr(bar + 1), err);
    }
    const bool isLvm = startsWithNoCase(sourceId, kLvmPrefix);
    const bool isLdm = startsWithNoCase(sourceId, kLdmPrefix);
    const bool isSs = startsWithNoCase(sourceId, kSsPrefix);
    const bool isZfs = startsWithNoCase(sourceId, kZfsPrefix);
    const bool isBtrfs = startsWithNoCase(sourceId, kBtrfsPrefix);
    if (isLvm || isLdm || isSs || isZfs || isBtrfs) {
        const size_t prefixLen = isLvm ? (sizeof(kLvmPrefix) - 1)
                                 : isLdm ? (sizeof(kLdmPrefix) - 1)
                                 : isZfs ? (sizeof(kZfsPrefix) - 1)
                                 : isBtrfs ? (sizeof(kBtrfsPrefix) - 1)
                                         : (sizeof(kSsPrefix) - 1);
        const std::string memberList = sourceId.substr(prefixLen);
        std::vector<std::string> paths;
        for (size_t start = 0;;) {
            const size_t bar = memberList.find('|', start);
            const std::string item = memberList.substr(start, bar == std::string::npos ? std::string::npos : bar - start);
            // zfs keeps positional gaps: the missing token marks a degraded
            // raidz child and MUST keep its slot in the member list.
            if (!item.empty() || isZfs) paths.push_back(item);
            if (bar == std::string::npos) break;
            start = bar + 1;
        }
        const size_t maxMembers = isSs ? 64 : isZfs ? 32 : 16;
        const size_t minMembers = (isZfs || isBtrfs) ? 2 : 1;
        if (paths.size() < minMembers || paths.size() > maxMembers) {
            err = isLvm ? "LVM set requires 1 to 16 member images"
                  : isLdm ? "LDM set requires 1 to 16 member images"
                  : isZfs ? "a raidz set requires 2 to 32 member images"
                  : isBtrfs ? "a btrfs set requires 2 to 64 member images"
                          : "a Storage Spaces set requires 1 to 64 member images";
            return nullptr;
        }
        for (const std::string& path : paths) {
            if (isZfs && (path.empty() || path == "missing")) continue; // degraded slot
            byteback::ScanTarget target;
            std::string drivePath;
            int driveIndex = 0;
            if (!resolveSource(path, drivePath, target, driveIndex) || target.imagePath.empty()) {
                err = "volume members must be image files: " + path;
                return nullptr;
            }
        }
        std::shared_ptr<byteback::VirtualVolume> vol;
        std::string assembleErr;
        if (isLvm) {
            vol = byteback::assembleLvmFromEvidencePaths(paths);
        } else if (isLdm) {
            vol = byteback::assembleLdmFromEvidencePaths(paths);
        } else if (isZfs) {
            vol = byteback::zfs::assembleZfsPoolFromEvidencePaths(paths, assembleErr);
        } else if (isBtrfs) {
            vol = byteback::btrfs::assembleBtrfsFromEvidencePaths(paths, assembleErr);
        } else {
            vol = byteback::assembleStorageSpacesFromEvidencePaths(paths, assembleErr);
        }
        if (!vol || vol->capacity() == 0) {
            err = isLvm ? "could not assemble an LVM2 logical volume from these members"
                  : isLdm ? "could not assemble a Windows LDM volume from these members"
                  : isZfs ? ("could not assemble the raidz pool: " + assembleErr)
                  : isBtrfs ? ("could not assemble the btrfs volume: " + assembleErr)
                          : ("could not assemble the Storage Spaces pool: " + assembleErr);
            return nullptr;
        }
        return vol;
    }
    std::string memberList = sourceId.substr(sizeof(kRaidPrefix) - 1);
    std::string layout;
    if (memberList.compare(0, 6, "level=") == 0) {
        const size_t bar = memberList.find('|');
        if (bar == std::string::npos) {
            err = "invalid manual RAID layout";
            return nullptr;
        }
        layout = memberList.substr(0, bar);
        memberList.erase(0, bar + 1);
    }
    std::vector<std::string> paths;
    for (size_t start = 0;;) {
        const size_t bar = memberList.find('|', start);
        paths.push_back(memberList.substr(start, bar == std::string::npos ? std::string::npos : bar - start));
        if (bar == std::string::npos) break;
        start = bar + 1;
    }
    if (paths.size() < 2 || paths.size() > 64) {
        err = "a RAID set needs 2 to 64 members";
        return nullptr;
    }
    byteback::RaidGeometry geometry;
    size_t manualSpanWidth = 0;
    size_t manualParityDelay = 1;
    bool manualReverse = false;
    if (!layout.empty() && !parseRaidLayout(layout, paths.size(), geometry,
                                            &manualSpanWidth, &manualParityDelay, &manualReverse)) {
        err = "invalid manual RAID layout";
        return nullptr;
    }
    auto isMissingToken = [](const std::string& s) {
        std::string lo;
        lo.reserve(s.size());
        for (unsigned char c : s) lo.push_back(asciiLower(static_cast<char>(c)));
        return lo == "missing" || lo == "fail" || lo == "offline";
    };
    std::vector<std::shared_ptr<byteback::DiskReader>> slotReaders(paths.size());
    std::vector<byteback::DiskReader*> members;
    size_t missingCount = 0;
    for (size_t idx = 0; idx < paths.size(); ++idx) {
        const std::string& path = paths[idx];
        if (isMissingToken(path)) {
            ++missingCount;
            continue;
        }
        byteback::ScanTarget target;
        std::string drivePath;
        int driveIndex = 0;
        if (!resolveSource(path, drivePath, target, driveIndex)) {
            err = "invalid RAID member source: " + path;
            return nullptr;
        }
        auto r = std::make_shared<byteback::DiskReader>();
        const bool opened = !target.imagePath.empty()
                                ? r->attachEvidenceImage(target.imagePath, &err)
                                : r->openDrive(driveIndex);
        if (!opened) {
            err = "cannot open RAID member: " + path;
            return nullptr;
        }
        members.push_back(r.get());
        slotReaders[idx] = std::move(r);
    }
    if (members.empty()) {
        err = "degraded RAID requires at least one readable member";
        return nullptr;
    }
    const uint64_t size = members[0]->getDiskSize();
    bool sameSize = true;
    for (const byteback::DiskReader* m : members) {
        if (m->getDiskSize() != size) sameSize = false;
    }
    if (layout.empty()) {
        bool geometryReady = false;
        bool parityAmbiguous = false;
        if (sameSize && missingCount == 0 && byteback::detectRaidGeometry(members, geometry)) {
            if (geometry.parityStripeCandidates.empty()) {
                geometryReady = true;
            } else {
                parityAmbiguous = true;
            }
        }
        if (!geometryReady) {
            // Synology SHR stores mdadm metadata inside differently-sized
            // partitions, so the whole-disk equal-size gate cannot apply here.
            // This path is authoritative md metadata, not a relaxed RAID guess.
            if (auto shr = byteback::assembleShrFromOpenDisks(members)) {
                try {
                    if (shr->capacity() >= 512 && shr->read(0, 512).size() >= 512) return shr;
                } catch (...) {
                    // Fall through to the ordinary error below.
                }
            }
            if (!sameSize) {
                err = "RAID members differ in size";
                return nullptr;
            }
            if (missingCount > 0) {
                err = "degraded RAID with missing disks requires a manual RAID layout";
                return nullptr;
            }
            if (parityAmbiguous) {
                err = "parity cannot verify this geometry; a manual RAID layout is required";
                return nullptr;
            }
            err = "no RAID layout reached the confidence floor for these members";
            return nullptr;
        }
    } else {
        if (!sameSize) {
            err = "RAID members differ in size";
            return nullptr;
        }
        if (geometry.dataOffsetSectors * 512 >= size ||
            size - geometry.dataOffsetSectors * 512 < geometry.blockSize) {
            err = "manual RAID layout exceeds the member size";
            return nullptr;
        }
    }
    // Assembled slot i is input member memberOrder[i]; reuse already-opened
    // readers so BOTH evidence images AND live physical drives work without double-open.
    const uint32_t siblingSector = members[0]->getSectorSize() ? members[0]->getSectorSize() : 512u;
    std::vector<std::shared_ptr<byteback::DiskReader>> orderedReaders;
    std::vector<size_t> missingSlots;
    orderedReaders.reserve(paths.size());
    for (size_t slot = 0; slot < paths.size(); ++slot) {
        const size_t srcIdx = geometry.memberOrder.empty() ? slot : geometry.memberOrder[slot];
        if (!slotReaders[srcIdx]) {
            auto dummy = std::make_shared<byteback::DiskReader>();
            dummy->attachZeroVolume(size, siblingSector);
            orderedReaders.push_back(std::move(dummy));
            missingSlots.push_back(slot);
        } else {
            orderedReaders.push_back(slotReaders[srcIdx]);
        }
    }
    try {
        auto raid = std::make_shared<byteback::VirtualRaid>(
            geometry.level, std::move(orderedReaders), geometry.blockSize,
            geometry.dataOffsetSectors * 512, geometry.raid5Algorithm);
        for (size_t ms : missingSlots) raid->fail_disk(ms);
        if (manualSpanWidth > 0) raid->setSpanWidth(manualSpanWidth);
        if (manualParityDelay > 1) raid->setParityDelay(manualParityDelay);
        if (manualReverse) raid->setReverseLayout(true);
        if (raid->read(0, 512).size() < 512) {
            err = "the RAID volume could not be read from its members";
            return nullptr;
        }
        return raid;
    } catch (const std::exception& e) {
        err = std::string("the RAID volume could not be assembled: ") + e.what();
        return nullptr;
    }
}

// The scan path's source: a RAID set resolves to the "raid" drive path with no drive index.
// When s.raid is a RuntimeImageVolume wrapping a physical drive (not a virtual raid:/lvm:/... set),
// preserve the underlying physical drive index so resume/recovery still enforce media verification
// and the evidence-disk overwrite guard.
bool resolveScanSource(const bb_scan_session& s, std::string& drivePath, byteback::ScanTarget& target,
                       int& driveIndex) {
    if (s.raid) {
        drivePath = "raid";
        driveIndex = -1;
        if (!isRaidSourceId(s.sourceId)) {
            byteback::ScanTarget origTarget;
            std::string origDrivePath;
            int origIdx = -1;
            if (resolveSource(s.sourceId, origDrivePath, origTarget, origIdx) &&
                origTarget.imagePath.empty() && origIdx >= 0) {
                driveIndex = origIdx;
            }
        }
        return true;
    }
    return resolveSource(s.sourceId, drivePath, target, driveIndex);
}

} // namespace byteback::api

bb_scan_session* bb_scan_create(const bb_scan_options* opts) {
    if (!opts) {
        setError("bb_scan_create: options are null");
        return nullptr;
    }
    bb_scan_options_ex ex{};
    ex.base = *opts;
    ex.partition_start_sector = -1;
    ex.partition_size_sectors = 0;
    return bb_scan_create_ex(&ex);
}

bb_scan_session* bb_scan_create_ex(const bb_scan_options_ex* exOpts) {
    if (!exOpts) {
        setError("bb_scan_create_ex: options are null");
        return nullptr;
    }
    const bb_scan_options* opts = &exOpts->base;
    if (!opts->source_id || opts->source_id[0] == '\0') {
        setError("bb_scan_create: source_id is empty");
        return nullptr;
    }
    if (!opts->db_path || opts->db_path[0] == '\0') {
        setError("bb_scan_create: db_path is empty");
        return nullptr;
    }
    auto* s = new (std::nothrow) bb_scan_session();
    if (!s) {
        setError("bb_scan_create: out of memory");
        return nullptr;
    }
    s->sourceId = opts->source_id;
    s->deep = opts->deep != 0;
    s->dbPath = opts->db_path;
    s->partitionStartSector = exOpts->partition_start_sector;
    s->partitionSizeSectors = exOpts->partition_size_sectors;
    if (opts->unlock_kind < BB_UNLOCK_NONE || opts->unlock_kind > BB_UNLOCK_WD_BRIDGE) {
        setError("bb_scan_create: unknown unlock kind");
        delete s;
        return nullptr;
    }
    s->unlockKind = opts->unlock_kind;
    if (opts->unlock_secret) s->unlockSecret = opts->unlock_secret;
    if (s->unlockKind != BB_UNLOCK_NONE && s->unlockKind != BB_UNLOCK_BITLOCKER_CLEARKEY &&
        s->unlockSecret.empty()) {
        setError("bb_scan_create: an unlock kind needs a secret");
        delete s;
        return nullptr;
    }
    if (byteback::api::isRaidSourceId(s->sourceId)) {
        std::string err;
        if (s->sourceId.size() > 10 &&
            (s->sourceId[0] == 'i' || s->sourceId[0] == 'I') &&
            (s->sourceId[1] == 'o' || s->sourceId[1] == 'O') &&
            (s->sourceId[2] == 's' || s->sourceId[2] == 'S') &&
            s->sourceId.compare(3, 7, "backup:") == 0) {
            s->raid = byteback::assembleIosBackupVolume(s->sourceId.substr(10), err, s->unlockSecret);
        } else if (s->sourceId.size() > 9 &&
                   (s->sourceId[0] == 'e' || s->sourceId[0] == 'E') &&
                   s->sourceId.compare(1, 8, "cryptfs:") == 0) {
            s->raid = byteback::ecryptfs::assembleEcryptFsVolume(s->sourceId.substr(9), s->unlockSecret, err);
        } else {
            s->raid = byteback::api::assembleRaidSet(s->sourceId, err);
        }
        if (!s->raid) {
            setError("bb_scan_create: " + err);
            delete s;
            return nullptr;
        }
    }
    if (!s->store.open(s->dbPath)) {
        setError("bb_scan_create: cannot open scan database: " + s->dbPath);
        delete s;
        return nullptr;
    }
    // Audit chain parity with the bridge: one hash-chained log per scan db.
    // Keyed per-db binding (N1) — see auditLoggerForDb. Logger creation
    // spawns the writer thread; an exception here fails the session rather
    // than scan without forensic evidence. Note AuditLogger::Initialize
    // itself reports a file-open failure only on stderr (void return — a
    // pre-existing shared-code contract), so a session can exist whose
    // chain file never opens.
    try {
        s->auditLogger = auditLoggerForDb(s->dbPath);
    } catch (...) {
        setError("bb_scan_create: cannot initialize audit log");
        delete s;
        return nullptr;
    }
    s->auditLogger->LogEvent("SESSION_START | facade=1");
    return s;
}

bb_scan_session* bb_scan_open(const char* source_id, const char* db_path,
                              bb_progress_cb prog, bb_result_cb res,
                              bb_scan_event_cb events, void* user,
                              int* out_resumable) {
    return bb_scan_open_ex(source_id, db_path, BB_UNLOCK_NONE, nullptr,
                           prog, res, events, user, out_resumable, nullptr);
}

bb_scan_session* bb_scan_open_ex(const char* source_id, const char* db_path,
                                 int unlock_kind, const char* unlock_secret,
                                 bb_progress_cb prog, bb_result_cb res,
                                 bb_scan_event_cb events, void* user,
                                 int* out_resumable, double* out_progress) {
    if (!source_id || source_id[0] == '\0' || !db_path || db_path[0] == '\0') {
        setError("bb_scan_open: source_id and db_path are required");
        return nullptr;
    }
    if (out_resumable) *out_resumable = 0;
    if (out_progress) *out_progress = 0.0;
    std::error_code ec;
    if (!std::filesystem::is_regular_file(byteback::utf8Path(db_path), ec)) {
        setError(std::string("bb_scan_open: scan database does not exist: ") + db_path);
        return nullptr;
    }
    if (unlock_kind != BB_UNLOCK_NONE) {
        if (unlock_kind != BB_UNLOCK_BITLOCKER_PASSWORD &&
            unlock_kind != BB_UNLOCK_BITLOCKER_RECOVERY &&
            unlock_kind != BB_UNLOCK_LUKS1 &&
            unlock_kind != BB_UNLOCK_LUKS2 &&
            unlock_kind != BB_UNLOCK_FILEVAULT2_PASSWORD &&
            unlock_kind != BB_UNLOCK_VERACRYPT &&
            unlock_kind != BB_UNLOCK_BITLOCKER_BEK &&
            unlock_kind != BB_UNLOCK_BITLOCKER_CLEARKEY &&
            unlock_kind != BB_UNLOCK_IOS_BACKUP &&
            unlock_kind != BB_UNLOCK_ZFS_NATIVE &&
            unlock_kind != BB_UNLOCK_ECRYPTFS &&
            unlock_kind != BB_UNLOCK_WD_BRIDGE) {
            setError("bb_scan_open: unsupported unlock kind");
            return nullptr;
        }
        if (unlock_kind != BB_UNLOCK_BITLOCKER_CLEARKEY &&
            (!unlock_secret || unlock_secret[0] == '\0')) {
            setError("bb_scan_open: unlock secret is empty");
            return nullptr;
        }
    }
    auto* s = new (std::nothrow) bb_scan_session();
    if (!s) {
        setError("bb_scan_open: out of memory");
        return nullptr;
    }
    s->sourceId = source_id;
    s->dbPath = db_path;
    s->unlockKind = unlock_kind;
    if (unlock_kind != BB_UNLOCK_NONE && unlock_secret) {
        s->unlockSecret = unlock_secret;
    }
    if (byteback::api::isRaidSourceId(s->sourceId)) {
        std::string err;
        if (s->sourceId.size() > 10 &&
            (s->sourceId[0] == 'i' || s->sourceId[0] == 'I') &&
            (s->sourceId[1] == 'o' || s->sourceId[1] == 'O') &&
            (s->sourceId[2] == 's' || s->sourceId[2] == 'S') &&
            s->sourceId.compare(3, 7, "backup:") == 0) {
            s->raid = byteback::assembleIosBackupVolume(s->sourceId.substr(10), err, s->unlockSecret);
        } else if (s->sourceId.size() > 9 &&
                   (s->sourceId[0] == 'e' || s->sourceId[0] == 'E') &&
                   s->sourceId.compare(1, 8, "cryptfs:") == 0) {
            s->raid = byteback::ecryptfs::assembleEcryptFsVolume(s->sourceId.substr(9), s->unlockSecret, err);
        } else {
            s->raid = byteback::api::assembleRaidSet(s->sourceId, err);
        }
        if (!s->raid) {
            setError("bb_scan_open: " + err);
            delete s;
            return nullptr;
        }
    }
    if (!s->store.open(s->dbPath)) {
        setError("bb_scan_open: cannot open scan database: " + s->dbPath);
        delete s;
        return nullptr;
    }
    const int64_t scanId = s->store.getLatestScanId();
    if (scanId <= 0) {
        setError("bb_scan_open: database contains no scan sessions");
        s->store.close();
        delete s;
        return nullptr;
    }
    byteback::ScanState st = s->store.getScanState(scanId);
    s->scanId = scanId;
    s->deep = (st.scanType == "deep");
    if (st.status == 0) {
        if (s->deep) {
            s->store.completeScan(scanId, 4);
            st.status = 4;
        } else {
            s->store.reclaimOrphanRunningScans();
            st = s->store.getScanState(scanId);
        }
    }
    s->partitionStartSector = st.partitionStartSector;
    s->partitionSizeSectors = st.partitionSizeSectors;
    s->checkpointMeta.store(st.metadataComplete);
    s->checkpointCarve.store(st.carveResumeSector);
    s->lastScanned.store(st.scannedSectors);
    const int64_t existingCount = s->store.getFileCount(scanId);
    if (existingCount > 0) {
        s->filesFound.store(static_cast<uint32_t>(std::min<int64_t>(existingCount, UINT32_MAX)));
    }
    s->lastFileRowId = s->store.getMaxFileId(scanId);

    // Capture physical media identity if accessible so resume/recovery can verify it.
    byteback::ScanTarget target;
    std::string drivePath;
    int driveIndex = 0;
    if (byteback::api::resolveScanSource(*s, drivePath, target, driveIndex) && driveIndex >= 0) {
        byteback::DiskReader probe;
        if (probe.openDrive(driveIndex)) {
            const uint32_t ss = probe.getSectorSize();
            s->sectorSize = ss ? ss : 512;
            s->mediaIdentity = byteback::api::capturePhysicalMediaIdentity(driveIndex, &probe);
        }
    }

    if (s->unlockKind != BB_UNLOCK_NONE) {
        if (!unlockSession(s)) {
            s->store.close();
            delete s;
            return nullptr;
        }
    }

    try {
        s->auditLogger = auditLoggerForDb(s->dbPath);
    } catch (...) {
        setError("bb_scan_open: cannot initialize audit log");
        s->store.close();
        delete s;
        return nullptr;
    }

    s->progCb = prog;
    s->resCb = res;
    s->eventCb = events;
    s->user = user;
    const bool resumable = s->deep && (st.status == 4 || st.status == 0);
    s->state.store(resumable ? bb_scan_session::StatePaused : bb_scan_session::StateFinished,
                   std::memory_order_release);
    if (out_resumable) *out_resumable = resumable ? 1 : 0;
    if (out_progress) {
        if (!resumable && st.status == 1) {
            *out_progress = 1.0;
        } else if (st.totalSectors > 0) {
            const double r = static_cast<double>(st.scannedSectors) / static_cast<double>(st.totalSectors);
            *out_progress = r < 0.0 ? 0.0 : (r > 1.0 ? 1.0 : r);
        } else {
            *out_progress = 0.0;
        }
    }
    s->auditLogger->LogEvent("SESSION_OPEN | scanId=" + std::to_string(s->scanId) +
                             " | resumable=" + (resumable ? "1" : "0"));
    return s;
}

// ---- facade lifecycle serialization design ----
//
// lifecycleOpMu is the end-to-end operation serializer for the public scan
// lifecycle entry points below (start/pause/cancel/resume). It makes each
// control call one linearizable operation: no concurrent caller can enter
// the join/prep/commit pipeline while another caller is inside it.
// lifecycleMu is the shorter state-machine validation mutex. Every facade or
// worker state transition is validated and published inside lifecycleMu, and
// every coordinator stop request or leg spawn that depends on that state is
// issued inside the same critical section.
//
// lifecycleMu deliberately is NOT held across the old-leg join in resume:
// the worker being joined acquires lifecycleMu to finalize pause state, so
// that ordering would self-deadlock. The operation lock closes the resulting
// window instead — while one lifecycle operation waits for the worker, every
// other public lifecycle operation is still serialized behind it. Lock order
// is lifecycleOpMu -> lifecycleMu. Scan workers acquire lifecycleMu but never
// lifecycleOpMu, so there is no join cycle.
//
// Linearization points:
// - start: StateCreated validation inside lifecycleMu, then the
//   Created -> Running publication and leg spawn inside that same lock;
// - pause/cancel: state validation plus pauseRequested/cancelRequested and
//   the coordinator stop request inside lifecycleMu;
// - resume: entry validation inside lifecycleMu, the prior-leg join outside
//   lifecycleMu but inside lifecycleOpMu, then StatePaused
//   revalidation and all preparation/commit mutation inside lifecycleMu;
// - worker finish: Paused/Finished publication inside lifecycleMu. PAUSED is
//   emitted just before that publication so a synchronous STOPPED can never
//   overlap or precede it; a cancel recorded in the window is converted by
//   the same worker after the mutex-protected state decision.
//
// bb_scan_destroy is the lifetime boundary rather than a control operation:
// the public contract makes overlapping use of the handle invalid once
// destroy is entered. It still joins the worker before deleting the session.

int bb_scan_start(bb_scan_session* s, bb_progress_cb prog, bb_result_cb res,
                  bb_scan_event_cb events, void* user) {
    if (!s) {
        setError("bb_scan_start: session is null");
        return -1;
    }
    std::lock_guard<std::mutex> opLock(s->lifecycleOpMu);
    std::lock_guard<std::mutex> lifecycleLock(s->lifecycleMu);
    if (s->state.load() != bb_scan_session::StateCreated) {
        setError("bb_scan_start: scan already started");
        return -1;
    }

    byteback::ScanTarget target;
    std::string drivePath;
    int driveIndex = 0;
    if (!byteback::api::resolveScanSource(*s, drivePath, target, driveIndex)) {
        setError("bb_scan_start: invalid source id: " + s->sourceId);
        return -1;
    }

    if (s->unlockKind != BB_UNLOCK_NONE && !s->fvek && !unlockSession(s)) {
        return -1;
    }

    // Probe-open the source: scan failure is otherwise silent in this API
    // (errors surface synchronously here or not at all), and the probe
    // yields the sector size for byte conversion. The scan worker re-opens
    // the same source on its own thread.
    {
        byteback::DiskReader probe;
        bool opened = false;
        std::string err;
        if (s->raid) {
            probe.setRaidBackend(s->raid);
            opened = true;
        } else if (!target.imagePath.empty()) {
            opened = probe.attachEvidenceImage(target.imagePath, &err);
        } else {
            opened = probe.openDrive(driveIndex);
            if (!opened) {
#ifdef _WIN32
                if (GetLastError() == ERROR_ACCESS_DENIED) {
                    err = "Access denied. Run Byteback as administrator to scan a physical disk.";
                } else
#endif
                {
                    err = "openDrive failed (index " + std::to_string(driveIndex) + ")";
                }
            }
        }
        if (!opened) {
            setError("bb_scan_start: cannot open scan source: " +
                     (err.empty() ? std::string("unknown error") : err));
            return -1;
        }
        const uint32_t ss = probe.getSectorSize();
        s->sectorSize = ss ? ss : 512;
        s->mediaIdentity = driveIndex >= 0
            ? byteback::api::capturePhysicalMediaIdentity(driveIndex, &probe)
            : PhysicalMediaIdentity{};
    }

    if (!tryAcquireScanSlot()) {
        setError("bb_scan_start: another scan is already running");
        return -1;
    }
    s->holdsScanSlot.store(true);

    const char* scanType = s->deep ? "deep" : "quick";
    s->scanId = s->store.createScan(driveIndex, scanType, 0);
    if (s->scanId <= 0) {
        releaseScanSlot(s);
        setError("bb_scan_start: cannot create scan row in database");
        return -1;
    }
    if (s->partitionStartSector >= 0) {
        s->store.setScanPartition(s->scanId, s->partitionStartSector, s->partitionSizeSectors);
    }

    // Retain the scan-volume binding in the scan row for diagnostics and a
    // future scan-adopt API. For physical drives this disk set is positional
    // metadata, not media proof: the enforceable Phase 2 identity is the
    // in-memory snapshot captured above and checked on resume/recovery.
    {
        const std::string bindPath = target.imagePath;
        const std::vector<int> evidenceDisks =
            (driveIndex >= 0) ? std::vector<int>{driveIndex} : std::vector<int>{};
        if (!bindPath.empty() || !evidenceDisks.empty()) {
            s->store.setScanVolumeBinding(s->scanId, bindPath, evidenceDisks);
        }
    }

    s->progCb = prog;
    s->resCb = res;
    s->eventCb = events;
    s->user = user;
    s->filesFound.store(0);
    s->lastScanned.store(0);
    s->checkpointMeta.store(false);
    s->checkpointCarve.store(0);
    s->checkpointPending.store(false);
    s->dbFlushFailed.store(false);
    s->clearRecordsOnFirstFile.store(false);
    s->pauseRequested.store(false);
    s->cancelRequested.store(false);
    s->totalSectorsSet = false;
    s->lastFileRowId = 0;
    s->pendingEntries.clear();
    s->lastDbProgress = {};
    s->lastCheckpointWrite = {};
    s->lastProgCb = {};
    s->dedup.clear();
    // SCAN_START is chained BEFORE the worker spawns (N1): a tiny scan can
    // otherwise reach scanFinished and chain SCAN_END before this thread
    // enqueued SCAN_START — end-before-start even within one session. Both
    // events are non-critical, so they travel the same FIFO queue, and
    // enqueue order is the chain order.
    s->auditLogger->LogEvent(
        "SCAN_START | drive=" + drivePath + " | type=" + scanType +
        " | scanId=" + std::to_string(s->scanId));
    // StateRunning publication and the leg spawn are one lifecycleMu critical
    // section. ScanCoordinator::startScan resets the coordinator stop flag as
    // the leg starts, so a stop request landing inside that startup window
    // would be overwritten and lost. bb_scan_pause/bb_scan_cancel issue their
    // stop requests under the same mutex, and they can observe StateRunning
    // — the precondition for issuing one at all — only after this section
    // has ended, so their requestStop always lands after the window closed.
    bool legStarted = false;
    std::string legSpawnError;
    {
        s->state.store(bb_scan_session::StateRunning, std::memory_order_release);
        try {
            startLeg(s, drivePath, std::move(target), driveIndex);
            legStarted = true;
        } catch (const std::exception& e) {
            legSpawnError = e.what();
        } catch (...) {
        }
        if (!legStarted) {
            // Thread spawn failed: no scan worker means scanFinished never
            // runs, so the slot, the state machine and the scan row all
            // unwind here. The audit chain still closes the lifecycle it
            // opened: the scan row is failed(3) and the chain records the
            // same terminal transition below.
            s->state.store(bb_scan_session::StateCreated, std::memory_order_release);
            s->store.completeScan(s->scanId, 3);
            releaseScanSlot(s);
        }
    }
    if (!legStarted) {
        s->auditLogger->LogEvent(
            "SCAN_END | scanId=" + std::to_string(s->scanId) + " | status=3");
        setError(legSpawnError.empty()
                     ? std::string("bb_scan_start: cannot start scan thread")
                     : "bb_scan_start: cannot start scan thread: " + legSpawnError);
        return -1;
    }
    return 0;
}

int bb_scan_cancel(bb_scan_session* s) {
    if (!s) {
        setError("bb_scan_cancel: session is null");
        return -1;
    }
    std::lock_guard<std::mutex> opLock(s->lifecycleOpMu);
    bool fireStopped = false;
    {
        std::lock_guard<std::mutex> lock(s->lifecycleMu);
        const int st = s->state.load();
        if (st == bb_scan_session::StateCreated || st == bb_scan_session::StateFinished) {
            return 0; // nothing running: the cancelled end state already holds
        }
        s->cancelRequested.store(true, std::memory_order_release);
        if (st == bb_scan_session::StatePaused) {
            // The scan already checkpoint-stopped and its row is paused(4);
            // cancellation is final, so the row closes as stopped(2).
            s->store.completeScan(s->scanId, 2);
            s->state.store(bb_scan_session::StateFinished, std::memory_order_release);
            fireStopped = true;
        } else {
            // Issued inside lifecycleMu because every leg startup publishes
            // StateRunning and spawns under the same mutex: this stop request
            // therefore linearizes strictly after the startup window in which
            // ScanCoordinator::startScan resets the stop flag, so it can
            // never be overwritten by the leg it is meant to stop.
            s->coordinator.requestStop();
        }
    }

    if (fireStopped) {
        // The paused scan's chain recorded SCAN_END status=4 when it
        // checkpoint-stopped; the conversion to stopped(2) is a separate
        // terminal transition and is chained as such.
        s->auditLogger->LogEvent(
            "SCAN_CANCEL | scanId=" + std::to_string(s->scanId) + " | status=2");
        // StatePaused is published only after the worker's PAUSED emission
        // returns, so this synchronous STOPPED cannot overlap or precede it.
        // Results cannot be stranded: the paused leg flushed its last batch
        // before firing PAUSED.
        fireEvent(s, BB_SCAN_EVENT_STOPPED, "");
    }
    return 0;
}

int bb_scan_pause(bb_scan_session* s) {
    if (!s) {
        setError("bb_scan_pause: session is null");
        return -1;
    }
    std::lock_guard<std::mutex> opLock(s->lifecycleOpMu);
    // Pause participates in the same lifecycleMu serialization as cancel and
    // the resume/start commit: the stop request must never land inside a
    // leg-startup window, because ScanCoordinator::startScan resets the
    // coordinator stop flag as the leg spawns. Leg startups hold lifecycleMu
    // for their StateRunning publication and spawn, so a requestStop issued
    // under the mutex — and only ever issued for a scan already observed
    // running — always lands after that window closed.
    std::lock_guard<std::mutex> lock(s->lifecycleMu);
    if (s->state.load() != bb_scan_session::StateRunning) {
        setError("bb_scan_pause: scan is not running");
        return -1;
    }
    // Checkpoint-stop per spec: workers stop at the next checkpoint, the
    // checkpoint cursor lands in the scan db, and the in-flight completion
    // moves the session to StatePaused. The stop is asynchronous — the scan
    // thread winds down inside bb_scan_resume/destroy if they come next.
    s->pauseRequested.store(true);
    s->coordinator.requestStop();
    return 0;
}

int bb_scan_resume(bb_scan_session* s) {
    if (!s) {
        setError("bb_scan_resume: session is null");
        return -1;
    }
    // The whole resume — entry validation, old-leg join, preparation and
    // commit — is one serialized lifecycle operation. lifecycleOpMu remains
    // held across the join, where lifecycleMu cannot be held; therefore no
    // concurrent resume can join the same std::thread, mutate dedup state,
    // or stop the leg this operation later commits.
    std::lock_guard<std::mutex> opLock(s->lifecycleOpMu);
    {
        std::lock_guard<std::mutex> entryLock(s->lifecycleMu);
        const int st = s->state.load();
        if (st == bb_scan_session::StateCreated) {
            setError("bb_scan_resume: scan never started");
            return -1;
        }
        if (st == bb_scan_session::StateFinished) {
            setError("bb_scan_resume: scan already finished; nothing to resume");
            return -1;
        }
        if (st == bb_scan_session::StateRunning && !s->pauseRequested.load()) {
            setError("bb_scan_resume: scan is running; pause it first");
            return -1;
        }
    }

    // The checkpoint-stop may still be in flight: join the scan thread so
    // the resume cursor, dedup state and db row are final before continuing.
    // scanFinished runs inside that join — by the time stopScan returns the
    // session is either Paused or terminally Finished. The join must stay
    // OUTSIDE lifecycleMu: the worker's pause finalization takes that mutex,
    // so joining while holding it would deadlock. lifecycleOpMu is still held,
    // so only the worker can change the lifecycle state during this wait.
    if (s->testResumeHook) s->testResumeHook(1);
    s->coordinator.stopScan();

    // From here through the spawn, every preparation mutation and lifecycle
    // transition is inside the state-machine lock. Holding the lock across
    // preparation is deliberate: dedup hydration, RESET arming, the scan-slot
    // acquisition, the row update and StateRunning publication all belong to
    // one validated Paused -> Running transition, with no stale-prep window
    // for a later lifecycle operation to race.
    std::lock_guard<std::mutex> lifecycleLock(s->lifecycleMu);
    // Resume is valid ONLY from a genuinely-paused session. Observing
    // StatePaused under lifecycleMu proves no cancel has linearized: a
    // cancel that landed before pause finalization was converted into the
    // worker-emitted terminal STOPPED, and a cancel landing after it
    // converts the paused session synchronously — both publish StateFinished.
    // A cancel racing this operation blocks on lifecycleOpMu until the whole
    // commit is done and then linearizes against the running new leg instead.
    // cancelRequested is therefore guaranteed false here and is deliberately
    // NOT cleared: clearing a recorded cancel is exactly the resurrection
    // this serialization exists to prevent.
    if (s->state.load() != bb_scan_session::StatePaused) {
        setError("bb_scan_resume: scan finished during stop; nothing to resume");
        return -1;
    }
    if (!s->deep) {
        // Reachable now that any mid-scan pause stores paused(4): quick
        // scans have no carve checkpoint, so the bridge rejects their resume
        // outright (bridge_scan.cpp resumeScanId path) and the facade
        // mirrors it.
        setError("bb_scan_resume: quick scan cannot resume; start a new scan");
        return -1;
    }
    byteback::ScanTarget target;
    std::string drivePath;
    int driveIndex = 0;
    if (!byteback::api::resolveScanSource(*s, drivePath, target, driveIndex)) {
        setError("bb_scan_resume: invalid source id: " + s->sourceId);
        return -1;
    }
    if (driveIndex >= 0) {
        // PhysicalDriveN is only a positional slot. Before reusing it, prove
        // that the media now behind N is the media captured when this scan
        // started; otherwise a remove/reinsert or enumeration change could
        // splice another disk into this scan generation.
        std::string mediaErr;
        if (!byteback::api::verifySessionPhysicalMedia(*s, driveIndex, mediaErr)) {
            setError("bb_scan_resume: " + mediaErr + "; refusing resume");
            return -1;
        }
    }
    target.resumeAtSector = s->lastScanned.load();
    target.metadataComplete = s->checkpointMeta.load();
    target.carveResumeSector = s->checkpointCarve.load();

    if (!target.metadataComplete) {
        // Resumed inside the metadata phase: the tables are walked again, so
        // the old rows must go or every file is listed twice. They go with
        // the first new record — a resume that cannot open its source keeps
        // the browsable results (bridge semantics, copied).
        s->clearRecordsOnFirstFile.store(true);
    } else {
        // Hydrate dedup from the stored rows via O(1)-RAM keyset streaming so
        // the resumed carve drops files already stored behind the checkpoint
        // without materializing all FileRecords or touching runs_json/blobs.
        s->dedup.clear();
        if (!s->store.streamDedupHydration(s->scanId, [&](const byteback::DedupHydrationRow& row) {
                s->dedup.observeHydrationRow(row.startSector, row.endSector, row.startByteOffset,
                                             row.sizeBytes, row.confidence, row.source,
                                             row.path, row.name, row.contentHash);
            })) {
            setError("bb_scan_resume: cannot hydrate dedup index from scan database");
            return -1;
        }
    }

    // Test-only interleaving gate (bb_scan_session::testResumeCommitGate):
    // a deterministic pause inside the serialized commit window, after the
    // old leg is joined and before the lifecycle mutation completes. Inert
    // when unarmed.
    if (s->testResumeCommitGate.load(std::memory_order_acquire) == 1) {
        s->testResumeCommitGate.store(2, std::memory_order_release);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (s->testResumeCommitGate.load(std::memory_order_acquire) != 3 &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        s->testResumeCommitGate.store(0, std::memory_order_release);
    }

    if (!tryAcquireScanSlot()) {
        // Another session took the slot while this one was paused — the
        // pause itself stays valid (row still paused(4)); resume can be
        // retried once the other scan finishes.
        setError("bb_scan_resume: another scan is already running");
        return -1;
    }
    s->holdsScanSlot.store(true);
    if (!s->store.setScanRunning(s->scanId)) {
        releaseScanSlot(s);
        setError("bb_scan_resume: cannot mark scan running in database");
        return -1;
    }
    s->pauseRequested.store(false);
    // StateRunning publication and the leg spawn are one critical section —
    // see bb_scan_start. A pause/cancel linearizing after this point issues
    // its stop request strictly after ScanCoordinator::startScan's stop-flag
    // reset window closed, so the new leg can never run uncancelled.
    s->state.store(bb_scan_session::StateRunning, std::memory_order_release);
    try {
        startLeg(s, drivePath, std::move(target), driveIndex);
    } catch (...) {
        // No scan worker spawned: the session goes back to Paused so the
        // resume can be retried, and the row goes back to paused(4) with it
        // (completeScan is a plain status UPDATE — safe to reuse here).
        s->state.store(bb_scan_session::StatePaused, std::memory_order_release);
        s->pauseRequested.store(true);
        s->store.completeScan(s->scanId, 4);
        releaseScanSlot(s);
        setError("bb_scan_resume: cannot start scan thread");
        return -1;
    }
    if (s->testResumeHook) s->testResumeHook(2);
    return 0;
}

void bb_scan_destroy(bb_scan_session* s) {
    // Contract: destroying NULL is a no-op. Destroying the same non-null
    // handle twice is undefined, as with any plain-C handle. Calling destroy
    // from inside one of the session's own callbacks self-joins the scan
    // thread — the header documents that as forbidden.
    if (!s) return;
    bb_recover_cancel(s);
    s->coordinator.stopScan(); // requestStop + join; no callback outlives this
    {
        // A recovery batch (api_recovery.cpp) can still be in flight; join
        // it before closing the store it reads through, so no recovery
        // callback outlives destroy either.
        std::lock_guard<std::mutex> lock(s->recoverMu);
        if (s->recoverThread.joinable()) s->recoverThread.join();
    }
    sqlite3_close(s->queryDb); // NULL-safe: no-op when no query ran
    s->store.close();
    delete s;
}

// Takes no lifecycle lock: a read must never wait behind start/pause/resume/cancel.
int bb_query_files(bb_scan_session* s, uint64_t afterFileId, uint32_t limit,
                   bb_file_entry* out, uint32_t* count, uint32_t* generation) {
    if (!s || !out || !count || !generation) {
        setError("bb_query_files: null argument");
        return -1;
    }
    // Acquire pairs with start's publication, which orders scanId before this read.
    if (s->state.load(std::memory_order_acquire) == bb_scan_session::StateCreated) {
        setError("bb_query_files: no scan has started on this session");
        return -1;
    }
    std::lock_guard<std::mutex> lock(s->queryMu);
    if (!s->queryDb) {
        // READONLY: a missing scan db is an error, never a fresh empty file.
        if (sqlite3_open_v2(s->dbPath.c_str(), &s->queryDb,
                            SQLITE_OPEN_READONLY | SQLITE_OPEN_FULLMUTEX, nullptr) != SQLITE_OK) {
            sqlite3_close(s->queryDb);
            s->queryDb = nullptr;
            setError("bb_query_files: cannot open scan database: " + s->dbPath);
            return -1;
        }
        sqlite3_busy_timeout(s->queryDb, byteback::kScanDbBusyTimeoutMs);
        sqlite3_create_function(
            s->queryDb, "bb_is_nsrl_md5", 1, SQLITE_UTF8, nullptr,
            [](sqlite3_context* ctx, int argc, sqlite3_value** argv) {
                if (argc != 1 || sqlite3_value_type(argv[0]) != SQLITE_TEXT) {
                    sqlite3_result_int(ctx, 0);
                    return;
                }
                const char* txt = reinterpret_cast<const char*>(sqlite3_value_text(argv[0]));
                const int len = sqlite3_value_bytes(argv[0]);
                const bool hit = txt && len == 32 &&
                                 byteback::api::isNsrlKnownMd5(txt, static_cast<size_t>(len));
                sqlite3_result_int(ctx, hit ? 1 : 0);
            },
            nullptr, nullptr);
    }
    // The generation is read before and after the page. RESET clears rows
    // before it bumps, so a page whose generation holds across the read
    // contains only that generation's rows. Otherwise the read is retried.
    for (int attempt = 0; attempt < 3; ++attempt) {
        const uint32_t before = s->resultsGeneration.load();
        uint32_t n = 0;
        if (!queryFilePage(s->queryDb, s->scanId, afterFileId, limit, out, n)) return -1;
        if (s->resultsGeneration.load() == before) {
            // resetFailed is set before the bump, so a read that finished
            // unchanged while the failure was pending is refused as well.
            if (s->resetFailed.load()) {
                setError("bb_query_files: results could not be reset; the scan stopped");
                return -1;
            }
            *count = n;
            *generation = before;
            return 0;
        }
    }
    setError("bb_query_files: results generation changed during read; retry");
    return -1;
}

int bb_query_files_ex(bb_scan_session* s, const bb_file_filter* filter,
                      uint32_t offset, uint32_t limit,
                      bb_file_entry_ex* out, uint32_t* count, uint32_t* generation) {
    if (!out || !count) {
        setError("bb_query_files_ex: null argument");
        return -1;
    }
    return runReadOnlyQuery(s, "bb_query_files_ex", generation, [&](sqlite3* db, int64_t scanId) {
        std::string sql =
            "SELECT id, name, path, size_bytes, confidence, extension, category, "
            "source, status, created_at, modified_at "
            "FROM files WHERE scan_id = ?";
        appendExFilterSql(sql, filter);
        if (s->hideKnownOs.load() && byteback::api::hasNsrlLoaded()) {
            sql += " AND (content_hash = '' OR bb_is_nsrl_md5(content_hash) = 0)";
        }
        sql += " ORDER BY ";
        sql += whitelistedOrderSql(filter ? filter->order_by : nullptr);
        sql += (offset == 0u) ? " LIMIT ?;" : " LIMIT ? OFFSET ?;";
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
            setError(std::string("bb_query_files_ex: ") + sqlite3_errmsg(db));
            sqlite3_finalize(stmt);
            return false;
        }
        int bind = 1;
        sqlite3_bind_int64(stmt, bind++, scanId);
        bindExFilter(stmt, bind, filter);
        sqlite3_bind_int64(stmt, bind++, limit);
        if (offset != 0u) {
            sqlite3_bind_int64(stmt, bind++, offset);
        }
        uint32_t n = 0;
        int rc = SQLITE_DONE;
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW && n < limit) {
            byteback::FileRecord rec;
            rec.id = sqlite3_column_int64(stmt, 0);
            rec.name = columnText(stmt, 1);
            rec.path = columnText(stmt, 2);
            rec.sizeBytes = static_cast<uint64_t>(sqlite3_column_int64(stmt, 3));
            rec.confidence = sqlite3_column_int(stmt, 4);
            rec.extension = columnText(stmt, 5);
            rec.category = columnText(stmt, 6);
            rec.source = columnText(stmt, 7);
            rec.status = sqlite3_column_int(stmt, 8);
            rec.createdAt = sqlite3_column_int64(stmt, 9);
            rec.modifiedAt = sqlite3_column_int64(stmt, 10);

            out[n] = bb_file_entry_ex{};
            marshalEntry(out[n].base, rec);
            out[n].base.file_id = static_cast<uint64_t>(rec.id);
            copyTruncated(out[n].category, sizeof(out[n].category), rec.category);
            copyTruncated(out[n].extension, sizeof(out[n].extension), rec.extension);
            copyTruncated(out[n].source, sizeof(out[n].source), rec.source);
            out[n].status = rec.status;
            out[n].confidence = rec.confidence;
            out[n].created_at = rec.createdAt;
            out[n].modified_at = rec.modifiedAt;
            ++n;
        }
        if (rc != SQLITE_DONE && rc != SQLITE_ROW) {
            setError(std::string("bb_query_files_ex: ") + sqlite3_errmsg(db));
            sqlite3_finalize(stmt);
            return false;
        }
        sqlite3_finalize(stmt);
        *count = n;
        return true;
    });
}

int bb_count_files_ex(bb_scan_session* s, const bb_file_filter* filter,
                      uint64_t* total, uint32_t* generation) {
    if (!total) {
        setError("bb_count_files_ex: null argument");
        return -1;
    }
    return runReadOnlyQuery(s, "bb_count_files_ex", generation, [&](sqlite3* db, int64_t scanId) {
        std::string sql = "SELECT COUNT(*) FROM files WHERE scan_id = ?";
        appendExFilterSql(sql, filter);
        if (s->hideKnownOs.load() && byteback::api::hasNsrlLoaded()) {
            sql += " AND (content_hash = '' OR bb_is_nsrl_md5(content_hash) = 0)";
        }
        sql += ";";
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
            setError(std::string("bb_count_files_ex: ") + sqlite3_errmsg(db));
            sqlite3_finalize(stmt);
            return false;
        }
        int bind = 1;
        sqlite3_bind_int64(stmt, bind++, scanId);
        bindExFilter(stmt, bind, filter);
        int rc = sqlite3_step(stmt);
        if (rc != SQLITE_ROW) {
            setError(std::string("bb_count_files_ex: ") + sqlite3_errmsg(db));
            sqlite3_finalize(stmt);
            return false;
        }
        *total = static_cast<uint64_t>(sqlite3_column_int64(stmt, 0));
        sqlite3_finalize(stmt);
        return true;
    });
}

int bb_scan_set_hide_known_os(bb_scan_session* session, int hide) {
    if (!session) {
        setError("bb_scan_set_hide_known_os: null session");
        return -1;
    }
    session->hideKnownOs.store(hide != 0);
    return 0;
}

int bb_scan_set_runtime_image(bb_scan_session* session, const char* image_path) {
    if (!session) {
        setError("bb_scan_set_runtime_image: null session");
        return -1;
    }
    std::lock_guard<std::mutex> lock(session->lifecycleMu);
    if (session->state.load(std::memory_order_acquire) != bb_scan_session::StateCreated) {
        setError("bb_scan_set_runtime_image: scan already started");
        return -1;
    }
    if (!image_path || image_path[0] == '\0') {
        session->runtimeImagePath.clear();
        return 0;
    }

    const std::string raw(image_path);
    const bool allSpace = std::all_of(raw.begin(), raw.end(), [](unsigned char c) {
        return c == ' ' || c == '\t' || c == '\r' || c == '\n';
    });
    if (allSpace) {
        setError("bb_scan_set_runtime_image: destination path is empty");
        return -1;
    }

    auto hasPrefixNoCase = [](const std::string& s, const char* pfx) {
        for (size_t i = 0; pfx[i] != '\0'; ++i) {
            if (i >= s.size()) return false;
            if (byteback::api::asciiLower(s[i]) != byteback::api::asciiLower(pfx[i])) return false;
        }
        return true;
    };

    // Reject UNC / network shares and raw NT device paths up front before touching the network.
    if (hasPrefixNoCase(raw, "\\\\?\\UNC\\") || hasPrefixNoCase(raw, "//?/UNC/") ||
        hasPrefixNoCase(raw, "\\\\.\\") || hasPrefixNoCase(raw, "//./")) {
        setError("bb_scan_set_runtime_image: network shares and device paths are not valid destinations");
        return -1;
    }
    if (raw.size() >= 2 && raw[0] == '\\' && raw[1] == '\\') {
        const bool isExtLocalDrive =
            raw.size() >= 7 && raw[2] == '?' && raw[3] == '\\' &&
            ((raw[4] >= 'A' && raw[4] <= 'Z') || (raw[4] >= 'a' && raw[4] <= 'z')) &&
            raw[5] == ':' && (raw[6] == '\\' || raw[6] == '/');
        if (!isExtLocalDrive) {
            setError("bb_scan_set_runtime_image: UNC network shares are not valid destinations");
            return -1;
        }
    }
#ifdef _WIN32
    if (raw.size() >= 2 && raw[0] == '/' && raw[1] == '/') {
        const bool isExtLocalDrive =
            raw.size() >= 7 && raw[2] == '?' && raw[3] == '/' &&
            ((raw[4] >= 'A' && raw[4] <= 'Z') || (raw[4] >= 'a' && raw[4] <= 'z')) &&
            raw[5] == ':' && (raw[6] == '/' || raw[6] == '\\');
        if (!isExtLocalDrive) {
            setError("bb_scan_set_runtime_image: UNC network shares are not valid destinations");
            return -1;
        }
    }
#endif

    namespace fs = std::filesystem;
    const fs::path dest = byteback::utf8Path(raw);
    const fs::path fname = dest.filename();
    if (!dest.has_filename() || fname.empty() || fname == "." || fname == "..") {
        setError("bb_scan_set_runtime_image: destination must name a file");
        return -1;
    }
    const fs::path parent = dest.parent_path();
    if (parent.empty()) {
        setError("bb_scan_set_runtime_image: destination must include an existing parent folder");
        return -1;
    }
    std::error_code dirEc;
    if (fs::is_directory(dest, dirEc) && !dirEc) {
        setError("bb_scan_set_runtime_image: destination path is an existing directory");
        return -1;
    }
    const std::string folder = byteback::api::canonicalizeExistingDir(byteback::pathToUtf8(parent));
    if (folder.empty()) {
        setError("bb_scan_set_runtime_image: destination folder does not exist");
        return -1;
    }
    const std::string canonicalDest = byteback::pathToUtf8(byteback::utf8Path(folder) / fname);
    if (const char* violation = byteback::api::destPolicyViolation(canonicalDest)) {
        setError(std::string("bb_scan_set_runtime_image: destination rejected: ") + violation);
        return -1;
    }
    if (const char* violation = byteback::api::destPolicyViolation(folder)) {
        setError(std::string("bb_scan_set_runtime_image: destination rejected: ") + violation);
        return -1;
    }

    byteback::ScanTarget target;
    std::string drivePath;
    int driveIndex = -1;
    if (!byteback::api::resolveScanSource(*session, drivePath, target, driveIndex)) {
        setError("bb_scan_set_runtime_image: invalid session source id: " + session->sourceId);
        return -1;
    }
    // Never allow runtime cache image to overwrite the evidence image file itself.
    if (!target.imagePath.empty()) {
        const fs::path srcP = byteback::utf8Path(target.imagePath);
        const fs::path dstP = byteback::utf8Path(canonicalDest);
        std::error_code eqEc;
        bool sameFile = false;
        if (fs::exists(dstP, eqEc) && !eqEc && fs::exists(srcP, eqEc) && !eqEc) {
            eqEc.clear();
            sameFile = fs::equivalent(dstP, srcP, eqEc) && !eqEc;
        }
        if (!sameFile) {
            std::error_code c1Ec, c2Ec;
            auto normPath = [](std::string s) {
#ifdef _WIN32
                if (s.size() >= 4 && s.compare(0, 4, "\\\\?\\") == 0) s = s.substr(4);
                for (char& c : s) {
                    if (c == '/') c = '\\';
                    c = byteback::api::asciiLower(c);
                }
#endif
                return s;
            };
            const std::string cSrc = normPath(byteback::pathToUtf8(fs::weakly_canonical(srcP, c1Ec)));
            const std::string cDst = normPath(byteback::pathToUtf8(fs::weakly_canonical(dstP, c2Ec)));
            if (!c1Ec && !c2Ec && !cSrc.empty() && cSrc == cDst) sameFile = true;
        }
        if (sameFile) {
            setError("bb_scan_set_runtime_image: destination cannot be the same file as the source image");
            return -1;
        }
    }

    // Evidence-disk guard: fails closed for physical-drive scans; evidence-image scans
    // (driveIndex < 0) are exempt, matching bb_image_start / bb_recover_files.
    switch (byteback::api::destEvidenceVerdict(canonicalDest, driveIndex)) {
    case byteback::api::DestEvidenceVerdict::evidence:
        setError("bb_scan_set_runtime_image: destination is on the scanned source disk; "
                 "writing cache data there would overwrite evidence");
        return -1;
    case byteback::api::DestEvidenceVerdict::unclassifiable:
        setError("bb_scan_set_runtime_image: cannot verify the destination volume's physical disk; "
                 "refusing to enable runtime imaging");
        return -1;
    case byteback::api::DestEvidenceVerdict::clean:
        break;
    }

    session->runtimeImagePath = canonicalDest;
    return 0;
}

int bb_scan_set_thermal_limit(bb_scan_session* session, int max_temp_c) {
    if (!session) {
        setError("bb_scan_set_thermal_limit: null session");
        return -1;
    }
    std::lock_guard<std::mutex> lock(session->lifecycleMu);
    session->thermalMaxTempC = (max_temp_c > 0 && max_temp_c <= 120) ? max_temp_c : 0;
    return 0;
}

int bb_set_io_error_policy(const uint32_t* skip_codes, uint32_t count, int max_retries) {
    byteback::io_policy::setErrorPolicy(skip_codes, count, max_retries);
    return 0;
}

int bb_query_category_counts(bb_scan_session* s, bb_category_counts* out, uint32_t* generation) {
    if (!out) {
        setError("bb_query_category_counts: null argument");
        return -1;
    }
    return runReadOnlyQuery(s, "bb_query_category_counts", generation, [&](sqlite3* db, int64_t scanId) {
        std::string sql =
            "SELECT "
            "COUNT(*), "
            "COALESCE(SUM(CASE WHEN category = 'Image' THEN 1 ELSE 0 END), 0), "
            "COALESCE(SUM(CASE WHEN category = 'Document' THEN 1 ELSE 0 END), 0), "
            "COALESCE(SUM(CASE WHEN category = 'Video' THEN 1 ELSE 0 END), 0), "
            "COALESCE(SUM(CASE WHEN category = 'Audio' THEN 1 ELSE 0 END), 0), "
            "COALESCE(SUM(CASE WHEN category = 'Archive' THEN 1 ELSE 0 END), 0), "
            "COALESCE(SUM(CASE WHEN COALESCE(category, '') NOT IN ('Image','Document','Video','Audio','Archive') THEN 1 ELSE 0 END), 0), "
            "COALESCE(SUM(CASE WHEN status = 0 AND source NOT LIKE 'carver%' AND source != 'video_reconstructed' THEN 1 ELSE 0 END), 0), "
            "COALESCE(SUM(CASE WHEN status = 1 THEN 1 ELSE 0 END), 0), "
            "COALESCE(SUM(CASE WHEN source LIKE 'carver%' OR source = 'video_reconstructed' THEN 1 ELSE 0 END), 0) "
            "FROM files WHERE scan_id = ?";
        appendExFilterSql(sql, nullptr);
        sql += ";";
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
            setError(std::string("bb_query_category_counts: ") + sqlite3_errmsg(db));
            sqlite3_finalize(stmt);
            return false;
        }
        sqlite3_bind_int64(stmt, 1, scanId);
        int rc = sqlite3_step(stmt);
        if (rc != SQLITE_ROW) {
            setError(std::string("bb_query_category_counts: ") + sqlite3_errmsg(db));
            sqlite3_finalize(stmt);
            return false;
        }
        *out = bb_category_counts{};
        out->total               = static_cast<uint64_t>(sqlite3_column_int64(stmt, 0));
        out->image               = static_cast<uint64_t>(sqlite3_column_int64(stmt, 1));
        out->document            = static_cast<uint64_t>(sqlite3_column_int64(stmt, 2));
        out->video               = static_cast<uint64_t>(sqlite3_column_int64(stmt, 3));
        out->audio               = static_cast<uint64_t>(sqlite3_column_int64(stmt, 4));
        out->archive             = static_cast<uint64_t>(sqlite3_column_int64(stmt, 5));
        out->other               = static_cast<uint64_t>(sqlite3_column_int64(stmt, 6));
        out->deleted_count       = static_cast<uint64_t>(sqlite3_column_int64(stmt, 7));
        out->existing_count      = static_cast<uint64_t>(sqlite3_column_int64(stmt, 8));
        out->reconstructed_count = static_cast<uint64_t>(sqlite3_column_int64(stmt, 9));
        sqlite3_finalize(stmt);
        return true;
    });
}

int bb_query_file_ids_ex(bb_scan_session* s, const bb_file_filter* filter,
                         uint64_t* out, uint32_t max_count, uint32_t* count,
                         uint32_t* generation) {
    if (!out || !count) {
        setError("bb_query_file_ids_ex: null argument");
        return -1;
    }
    return runReadOnlyQuery(s, "bb_query_file_ids_ex", generation, [&](sqlite3* db, int64_t scanId) {
        std::string sql = "SELECT id FROM files WHERE scan_id = ?";
        appendExFilterSql(sql, filter);
        sql += " ORDER BY ";
        sql += whitelistedOrderSql(filter ? filter->order_by : nullptr);
        sql += " LIMIT ?;";
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
            setError(std::string("bb_query_file_ids_ex: ") + sqlite3_errmsg(db));
            sqlite3_finalize(stmt);
            return false;
        }
        int bind = 1;
        sqlite3_bind_int64(stmt, bind++, scanId);
        bindExFilter(stmt, bind, filter);
        sqlite3_bind_int64(stmt, bind++, max_count);
        uint32_t n = 0;
        int rc = SQLITE_DONE;
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW && n < max_count) {
            out[n++] = static_cast<uint64_t>(sqlite3_column_int64(stmt, 0));
        }
        if (rc != SQLITE_DONE && rc != SQLITE_ROW) {
            setError(std::string("bb_query_file_ids_ex: ") + sqlite3_errmsg(db));
            sqlite3_finalize(stmt);
            return false;
        }
        sqlite3_finalize(stmt);
        *count = n;
        return true;
    });
}

int bb_query_selected_bytes(bb_scan_session* s, const uint64_t* ids, uint32_t count,
                            uint64_t* total_bytes_out, uint32_t* generation) {
    if ((!ids && count > 0) || !total_bytes_out) {
        setError("bb_query_selected_bytes: null argument");
        return -1;
    }
    *total_bytes_out = 0;
    if (count == 0) return 0;
    // Deduplicate input IDs so repeated IDs are never double-counted.
    std::vector<uint64_t> uniq(ids, ids + count);
    std::sort(uniq.begin(), uniq.end());
    uniq.erase(std::unique(uniq.begin(), uniq.end()), uniq.end());
    return runReadOnlyQuery(s, "bb_query_selected_bytes", generation, [&](sqlite3* db, int64_t scanId) {
        // Prepare the full 500-ID batch statement ONCE and reuse it across chunks.
        constexpr size_t kBatch = 500u;
        uint64_t total = 0;
        auto runBatch = [&](sqlite3_stmt* stmt, size_t off, size_t n) -> bool {
            sqlite3_reset(stmt);
            sqlite3_clear_bindings(stmt);
            sqlite3_bind_int64(stmt, 1, scanId);
            for (size_t i = 0; i < n; ++i) {
                sqlite3_bind_int64(stmt, static_cast<int>(i + 2), static_cast<sqlite3_int64>(uniq[off + i]));
            }
            if (sqlite3_step(stmt) == SQLITE_ROW) {
                total += static_cast<uint64_t>(sqlite3_column_int64(stmt, 0));
            }
            return true;
        };
        auto prepareBatchStmt = [&](size_t n) -> sqlite3_stmt* {
            std::string sql = "SELECT COALESCE(SUM(size_bytes), 0) FROM files WHERE scan_id = ? AND id IN (";
            sql.reserve(sql.size() + n * 2 + 4);
            for (size_t i = 0; i < n; ++i) sql += (i == 0) ? "?" : ",?";
            sql += ");";
            sqlite3_stmt* stmt = nullptr;
            if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
                setError(std::string("bb_query_selected_bytes: ") + sqlite3_errmsg(db));
                sqlite3_finalize(stmt);
                return nullptr;
            }
            return stmt;
        };

        size_t off = 0;
        if (uniq.size() >= kBatch) {
            sqlite3_stmt* fullStmt = prepareBatchStmt(kBatch);
            if (!fullStmt) return false;
            while (off + kBatch <= uniq.size()) {
                runBatch(fullStmt, off, kBatch);
                off += kBatch;
            }
            sqlite3_finalize(fullStmt);
        }
        if (off < uniq.size()) {
            const size_t rem = uniq.size() - off;
            sqlite3_stmt* tailStmt = prepareBatchStmt(rem);
            if (!tailStmt) return false;
            runBatch(tailStmt, off, rem);
            sqlite3_finalize(tailStmt);
        }
        *total_bytes_out = total;
        return true;
    });
}

int bb_query_folders(bb_scan_session* s, bb_folder_entry* out, uint32_t max_count,
                     uint32_t* count, uint32_t* generation) {
    if (!out || !count || max_count == 0) {
        setError("bb_query_folders: invalid argument");
        return -1;
    }
    *count = 0;
    return runReadOnlyQuery(s, "bb_query_folders", generation, [&](sqlite3* db, int64_t scanId) {
        // Indexed GROUP BY on precomputed parent_dir (idx_files_scan_parent_dir) —
        // zero per-row C++ UDF calls on multi-million-row 10 TB+ scans.
        std::string sql =
            "SELECT parent_dir AS dir, COUNT(*) AS cnt, COALESCE(SUM(size_bytes), 0) AS total "
            "FROM files WHERE scan_id = ? "
            "AND source != 'carver_duplicate' AND source NOT IN (";
        sql += byteback::discoverySourcesSqlInList();
        sql += ") GROUP BY parent_dir ORDER BY cnt DESC, parent_dir ASC LIMIT ?;";
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db, sql.c_str(), -1, &stmt, nullptr) != SQLITE_OK) {
            setError(std::string("bb_query_folders: ") + sqlite3_errmsg(db));
            sqlite3_finalize(stmt);
            return false;
        }
        sqlite3_bind_int64(stmt, 1, scanId);
        sqlite3_bind_int64(stmt, 2, static_cast<sqlite3_int64>(max_count));
        uint32_t n = 0;
        int rc = SQLITE_DONE;
        while (n < max_count && (rc = sqlite3_step(stmt)) == SQLITE_ROW) {
            out[n] = bb_folder_entry{};
            const std::string dir = columnText(stmt, 0);
            copyTruncated(out[n].path, sizeof(out[n].path), dir.empty() ? std::string("/") : dir);
            out[n].file_count = static_cast<uint64_t>(sqlite3_column_int64(stmt, 1));
            out[n].total_bytes = static_cast<uint64_t>(sqlite3_column_int64(stmt, 2));
            ++n;
        }
        sqlite3_finalize(stmt);
        if (rc != SQLITE_DONE && n < max_count) {
            setError(std::string("bb_query_folders: ") + sqlite3_errmsg(db));
            return false;
        }
        *count = n;
        return true;
    });
}

int bb_query_timeline(bb_scan_session* s, uint32_t offset, uint32_t limit,
                      bb_timeline_event* out, uint32_t* count) {
    if (!s || !out || !count || limit == 0) {
        setError("bb_query_timeline: invalid argument");
        return -1;
    }
    *count = 0;
    uint32_t gen = 0;
    return runReadOnlyQuery(s, "bb_query_timeline", &gen, [&](sqlite3* db, int64_t scanId) {
        static const char kSql[] =
            "SELECT timestamp, COALESCE(mft_ref, 0), COALESCE(event_type, ''), "
            "COALESCE(file_name, ''), COALESCE(source, '') "
            "FROM timeline_events WHERE scan_id = ? "
            "ORDER BY timestamp DESC, id DESC LIMIT ? OFFSET ?;";
        sqlite3_stmt* stmt = nullptr;
        if (sqlite3_prepare_v2(db, kSql, -1, &stmt, nullptr) != SQLITE_OK) {
            setError(std::string("bb_query_timeline: ") + sqlite3_errmsg(db));
            sqlite3_finalize(stmt);
            return false;
        }
        sqlite3_bind_int64(stmt, 1, scanId);
        sqlite3_bind_int64(stmt, 2, limit);
        sqlite3_bind_int64(stmt, 3, offset);
        uint32_t n = 0;
        int rc = SQLITE_DONE;
        while ((rc = sqlite3_step(stmt)) == SQLITE_ROW && n < limit) {
            out[n] = bb_timeline_event{};
            out[n].timestamp = sqlite3_column_int64(stmt, 0);
            out[n].file_ref = static_cast<uint64_t>(sqlite3_column_int64(stmt, 1));
            copyTruncated(out[n].action, sizeof(out[n].action), columnText(stmt, 2));
            copyTruncated(out[n].filename, sizeof(out[n].filename), columnText(stmt, 3));
            copyTruncated(out[n].reason, sizeof(out[n].reason), columnText(stmt, 4));
            ++n;
        }
        sqlite3_finalize(stmt);
        if (rc != SQLITE_DONE && rc != SQLITE_ROW) {
            setError(std::string("bb_query_timeline: ") + sqlite3_errmsg(db));
            return false;
        }
        *count = n;
        return true;
    });
}

int bb_scan_bad_sectors(bb_scan_session* s, uint64_t* out_count,
                        uint64_t* out_lbas, uint32_t max_lbas, uint32_t* out_lba_count) {
    if (!s || !out_count) {
        setError("bb_scan_bad_sectors: null argument");
        return -1;
    }
    std::lock_guard<std::mutex> lk(s->badSectorMu);
    *out_count = s->badSectorCount;
    if (out_lba_count) *out_lba_count = 0;
    if (out_lbas && max_lbas > 0) {
        const uint32_t n = static_cast<uint32_t>(std::min<size_t>(s->badSectorLbas.size(), max_lbas));
        for (uint32_t i = 0; i < n; ++i) out_lbas[i] = s->badSectorLbas[i];
        if (out_lba_count) *out_lba_count = n;
    }
    return 0;
}

int bb_set_resource_dir(const char* directory) {
    try {
        if (directory && *directory) {
            const int count = byteback::CarvingEngine::setResourceSignatureDir(directory);
            if (count > 0) return count;
        }
        byteback::api::setError("bb_set_resource_dir: expected an absolute directory with signature files");
    } catch (...) {
        byteback::api::setError("bb_set_resource_dir: cannot load signature files");
    }
    return -1;
}

int bb_set_signature_overlay(const char* json_path) {
    try {
        const std::string path = (json_path && *json_path) ? std::string(json_path) : std::string();
        if (byteback::CarvingEngine::setSignatureOverlay(path)) return 0;
        byteback::api::setError("bb_set_signature_overlay: file missing or contains no valid signatures");
    } catch (...) {
        byteback::api::setError("bb_set_signature_overlay: cannot load custom signature file");
    }
    return -1;
}

int bb_signature_stats(uint32_t* total_out, uint32_t* active_out, uint32_t* unique_ext_out) {
    try {
        size_t total = 0, active = 0, uniqueExt = 0;
        byteback::CarvingEngine::globalSignatureStats(total, active, uniqueExt);
        if (total_out) *total_out = static_cast<uint32_t>(total);
        if (active_out) *active_out = static_cast<uint32_t>(active);
        if (unique_ext_out) *unique_ext_out = static_cast<uint32_t>(uniqueExt);
        return 0;
    } catch (...) {
        byteback::api::setError("bb_signature_stats: failed to inspect signature catalog");
        return -1;
    }
}

const char* bb_last_error(void) {
    return byteback::api::errorSlot();
}

int bb_detect_encryption(const char* source_id) {
    return bb_detect_encryption_at(source_id, 0);
}

int bb_detect_encryption_at(const char* source_id, uint64_t offset_sectors) {
    if (!source_id || source_id[0] == '\0') {
        setError("bb_detect_encryption: source_id is empty");
        return -1;
    }
    const std::string srcStr(source_id);
    if (srcStr.size() > 10 &&
        (srcStr[0] == 'i' || srcStr[0] == 'I') &&
        (srcStr[1] == 'o' || srcStr[1] == 'O') &&
        (srcStr[2] == 's' || srcStr[2] == 'S') &&
        srcStr.compare(3, 7, "backup:") == 0) {
        return byteback::isIosBackupEncrypted(srcStr.substr(10))
                   ? BB_ENCRYPTION_IOS_BACKUP
                   : BB_ENCRYPTION_NONE;
    }
    if (srcStr.size() > 9 &&
        (srcStr[0] == 'e' || srcStr[0] == 'E') &&
        srcStr.compare(1, 8, "cryptfs:") == 0) {
        return byteback::ecryptfs::isEcryptFsDirectory(srcStr.substr(9))
                   ? BB_ENCRYPTION_ECRYPTFS
                   : BB_ENCRYPTION_NONE;
    }
    byteback::DiskReader reader;
    if (byteback::api::isRaidSourceId(source_id)) {
        std::string err;
        auto raid = byteback::api::assembleRaidSet(source_id, err);
        if (!raid) {
            setError("bb_detect_encryption: " + err);
            return -1;
        }
        reader.setRaidBackend(std::move(raid));
    } else {
        byteback::ScanTarget target;
        std::string drivePath;
        int driveIndex = 0;
        if (!byteback::api::resolveSource(source_id, drivePath, target, driveIndex)) {
            setError(std::string("bb_detect_encryption: invalid source id: ") + source_id);
            return -1;
        }
        const bool opened = !target.imagePath.empty() ? reader.attachEvidenceImage(target.imagePath)
                                                       : reader.openDrive(driveIndex);
        if (!opened) {
            setError("bb_detect_encryption: cannot open the source");
            return -1;
        }
    }
    if (offset_sectors > UINT64_MAX / 512) {
        setError("bb_detect_encryption: sector offset overflow");
        return -1;
    }
    uint8_t head[512] = {};
    if (!reader.readBytes(offset_sectors * 512, sizeof(head), head).success) {
        setError("bb_detect_encryption: cannot read the start of the source");
        return -1;
    }
    if (byteback::looksLikeLuks1(head, sizeof(head))) return BB_ENCRYPTION_LUKS1;
    if (byteback::looksLikeLuks2(head, sizeof(head))) return BB_ENCRYPTION_LUKS2;
    // BitLocker's volume header carries the OEM id "-FVE-FS-" at offset 3.
    if (std::memcmp(head + 3, "-FVE-FS-", 8) == 0) return BB_ENCRYPTION_BITLOCKER;
    // FileVault2: an APFS container superblock (NXSB at +32) whose keylocker
    // prange (nx_keylocker @1296: paddr, block_count @1304) is populated —
    // the container keybag only exists once a volume is encrypted. The
    // keylocker lives past the first sector, so a second read is needed.
    // shortcut: a container whose encryption was later fully removed may
    // keep the keybag and over-detect; the unlock then fails cleanly.
    if (std::memcmp(head + 32, "NXSB", 4) == 0) {
        uint8_t nx[4096] = {};
        if (reader.readBytes(offset_sectors * 512, sizeof(nx), nx).success) {
            uint64_t kbBlocks = 0;
            for (int i = 0; i < 8; ++i) kbBlocks |= static_cast<uint64_t>(nx[1304 + i]) << (8 * i);
            if (kbBlocks != 0) return BB_ENCRYPTION_FILEVAULT2;
        }
    }
    // OpenZFS native encryption: check vdev label / uberblock dataset encryption flag.
    if (byteback::zfs::isZfsDatasetEncrypted(reader, offset_sectors * 512,
                                             reader.getDiskSize() > offset_sectors * 512
                                                 ? reader.getDiskSize() - offset_sectors * 512
                                                 : 0)) {
        return BB_ENCRYPTION_ZFS_NATIVE;
    }
    // Western Digital MyBook/MyPassport hardware bridge keyblock near end-of-disk.
    byteback::wd_bridge::KeyblockInfo wdKb;
    if (offset_sectors == 0 && byteback::wd_bridge::detectWdKeyblock(reader, wdKb)) {
        return BB_ENCRYPTION_WD_BRIDGE;
    }
    return BB_ENCRYPTION_NONE;
}

int bb_content_search(bb_scan_session* s, const char* query, int use_regex,
                      int (*progress)(uint64_t current, uint64_t total, void* user),
                      bb_content_match_cb cb, void* user) {
    if (!s || !query || !cb) {
        setError("bb_content_search: null argument");
        return -1;
    }
    const int state = s->state.load(std::memory_order_acquire);
    if (state == bb_scan_session::StateCreated || state == bb_scan_session::StateRunning ||
        state == bb_scan_session::StatePaused) {
        setError("bb_content_search: finish the scan before searching its content");
        return -1;
    }
    if (s->resetFailed.load()) {
        setError("bb_content_search: results could not be reset; the scan stopped");
        return -1;
    }
    byteback::ScanTarget target;
    std::string drivePath;
    int driveIndex = 0;
    if (!byteback::api::resolveScanSource(*s, drivePath, target, driveIndex)) {
        setError("bb_content_search: invalid source id: " + s->sourceId);
        return -1;
    }
    std::string err;
    if (driveIndex >= 0 && !byteback::api::verifySessionPhysicalMedia(*s, driveIndex, err)) {
        setError("bb_content_search: " + err);
        return -1;
    }
    byteback::DiskReader reader;
    bool opened = false;
    if (s->raid) {
        reader.setRaidBackend(s->raid);
        opened = true;
    } else if (!target.imagePath.empty()) {
        opened = reader.attachEvidenceImage(target.imagePath, &err);
    } else {
        opened = reader.openDrive(driveIndex);
    }
    if (!opened) {
        setError("bb_content_search: cannot open the source");
        return -1;
    }
    // copyXtsFvekFrom carries the key and the LUKS payload offset together.
    if (s->fvek) reader.copyXtsFvekFrom(*s->fvek);

    byteback::ContentSearchOptions opts;
    opts.useRegex = use_regex != 0;
    int matches = 0;
    std::atomic<bool> running{true};
    const int status = byteback::runContentSearch(
        s->store, reader, s->scanId, query, opts,
        [&](const byteback::FileRecord& fr) {
            bb_file_entry entry{};
            entry.file_id = static_cast<uint64_t>(fr.id);
            marshalEntry(entry, fr);
            ++matches;
            cb(&entry, user);
        },
        [&](uint64_t current, uint64_t total) {
            if (progress && progress(current, total, user) == 0) running.store(false);
        },
        &running);
    if (status == byteback::kContentSearchComplete) return matches;
    if (status == byteback::kContentSearchStopped) {
        setError("bb_content_search: stopped");
        return -2;
    }
    setError("bb_content_search: search stopped with status " + std::to_string(status));
    return -1;
}

int bb_audit_verify(bb_scan_session* s, bb_audit_result* out) {
    if (!s || !out) {
        setError("bb_audit_verify: null argument");
        return -1;
    }
    std::memset(out, 0, sizeof(*out));
    if (s->state.load(std::memory_order_acquire) == bb_scan_session::StateCreated) {
        setError("bb_audit_verify: no scan has started on this session");
        return -1;
    }
    // Flush any queued async audit entries before verifying the file chain.
    if (s->auditLogger) s->auditLogger->FlushPending();
    // The logger writes to <db path>.audit.log (see auditLoggerForDb).
    const auto result = forensic::VerifyAuditChainFile(s->dbPath + ".audit.log");
    out->ok = result.ok ? 1 : 0;
    out->entries = result.entries;
    out->broken_at = result.brokenAt;
    std::snprintf(out->detail, sizeof(out->detail), "%s", result.detail.c_str());
    return 0;
}

int bb_case_info_get(bb_scan_session* s, bb_case_info* out) {
    if (!s || !out) {
        setError("bb_case_info_get: null argument");
        return -1;
    }
    std::memset(out, 0, sizeof(*out));
    if (!s->store.isOpen()) {
        setError("bb_case_info_get: scan database is not open");
        return -1;
    }
    const byteback::CaseInfo ci = s->store.getCaseInfo();
    byteback::api::copyTruncated(out->case_number, sizeof(out->case_number), ci.caseNumber);
    byteback::api::copyTruncated(out->investigator, sizeof(out->investigator), ci.investigator);
    byteback::api::copyTruncated(out->agency, sizeof(out->agency), ci.agency);
    byteback::api::copyTruncated(out->notes, sizeof(out->notes), ci.notes);
    return 0;
}

int bb_case_info_set(bb_scan_session* s, const bb_case_info* info) {
    if (!s || !info) {
        setError("bb_case_info_set: null argument");
        return -1;
    }
    if (!s->store.isOpen()) {
        setError("bb_case_info_set: scan database is not open");
        return -1;
    }
    byteback::CaseInfo ci = s->store.getCaseInfo();
    ci.caseNumber = info->case_number;
    ci.investigator = info->investigator;
    ci.agency = info->agency;
    ci.notes = info->notes;
    if (!s->store.setCaseInfo(ci)) {
        setError("bb_case_info_set: failed to write case info");
        return -1;
    }
    return 0;
}

int bb_remote_probe(const char* host, int port, const char* pairing_token,
                    bb_drive_cb cb, void* user) {
    if (!host || host[0] == '\0' || port <= 0 || port > 65535) {
        byteback::api::setError("bb_remote_probe: host and port are required");
        return -1;
    }
    if (!pairing_token || pairing_token[0] == '\0') {
        byteback::api::setError("bb_remote_probe: pairing token is required");
        return -1;
    }
    if (!cb) {
        byteback::api::setError("bb_remote_probe: callback is null");
        return -1;
    }
    // Same threading contract as bb_list_drives: cb fires on a worker thread
    // that is joined before return.
    int count = 0;
    std::string error;
    try {
        std::thread worker([&] {
            std::vector<byteback::remote::DriveEntry> drives;
            std::string err;
            if (!byteback::remote::remoteListDrives(host, static_cast<uint16_t>(port),
                                                    pairing_token, drives, err)) {
                error = "bb_remote_probe: " + err;
                count = -1;
                return;
            }
            byteback::api::registerRemotePair(host, static_cast<uint16_t>(port), pairing_token);
            for (const auto& d : drives) {
                bb_drive_info info{};
                const std::string id = "remote://" + std::string(host) + ":" +
                                       std::to_string(port) + "/disk" + std::to_string(d.index);
                byteback::api::copyTruncated(info.id, sizeof(info.id), id);
                byteback::api::copyTruncated(info.label, sizeof(info.label),
                                             d.model.empty() ? id : d.model);
                info.size_bytes = d.sizeBytes;
                info.is_removable = 0;
                info.is_system = 0;
                info.is_ssd = d.ssd ? 1 : -1;
                cb(&info, user);
                ++count;
            }
        });
        worker.join();
    } catch (...) {
        byteback::api::setError("bb_remote_probe: probe failed");
        return -1;
    }
    if (count < 0) {
        byteback::api::setError(error.empty() ? "bb_remote_probe: probe failed" : error);
        return -1;
    }
    return count;
}
