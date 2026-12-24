#pragma once

#include <cstddef>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

namespace forensic {

// High-throughput MD5 lookup set (NIST NSRL RDS scale).
// - <= 5M hashes: sorted 128-bit Md5Key table + 64-bit split-block Bloom filter
//   completely in RAM (100% lock-free lookups, zero SQLite I/O).
// - > 5M hashes (full NIST RDSv3 SQLite DB): 64-bit split-block Bloom filter
//   (lock-free fast reject) fronting a cached prepared read-only SQLite query.
class NsrlLookup {
public:
    struct Md5Key {
        uint64_t hi = 0;
        uint64_t lo = 0;

        bool operator<(const Md5Key& o) const noexcept {
            return hi < o.hi || (hi == o.hi && lo < o.lo);
        }
        bool operator==(const Md5Key& o) const noexcept {
            return hi == o.hi && lo == o.lo;
        }
    };

    struct FastSet {
        std::vector<Md5Key> sortedKeys;
        std::vector<uint64_t> bloomWords;
        uint64_t bloomMask = 0;
        bool completeInMemory = false;
        size_t totalCount = 0;
    };

    static constexpr size_t kDefaultMaxInMemoryKeys = 5000000u;

    NsrlLookup() = default;
    ~NsrlLookup();
    NsrlLookup(const NsrlLookup&) = delete;
    NsrlLookup& operator=(const NsrlLookup&) = delete;

    bool loadFromFile(const std::string& path);

    void clear();
    bool contains(const std::string& md5Hex) const;
    bool contains(const char* md5Hex, size_t len) const;
    size_t size() const;
    bool isCompleteInMemory() const { return fastSet_.completeInMemory; }
    void setMaxInMemoryKeys(size_t maxKeys) { maxInMemoryKeys_ = maxKeys; }
    const std::string& lastPath() const { return lastPath_; }

private:
    static bool parseMd5(const char* hex, size_t len, Md5Key& out) noexcept;
    static bool normalizeMd5(std::string& hex);
    void closeDb();

    FastSet fastSet_;
    mutable std::mutex dbMu_;
    void* db_ = nullptr;         // sqlite3* (only kept when !fastSet_.completeInMemory)
    void* lookupStmt_ = nullptr; // cached sqlite3_stmt* guarded by dbMu_
    std::string tableName_ = "nsrl";
    bool caseInsensitive_ = false;
    size_t maxInMemoryKeys_ = kDefaultMaxInMemoryKeys;
    std::string lastPath_;
};

} // namespace forensic
