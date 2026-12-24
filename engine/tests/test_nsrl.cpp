#include "forensic/nsrl_lookup.h"

#include "test_temp_path.h"
#include "sqlite3.h"

#include <gtest/gtest.h>
#include <atomic>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

using forensic::NsrlLookup;

namespace {
void cleanupNsrl(const char* path) {
    std::remove(path);
    const std::string side = std::string(path) + ".byteback-nsrl.sqlite";
    std::remove(side.c_str());
}
} // namespace

TEST(NsrlLookup, LoadsBareHexLines) {
    const char* path = "test_nsrl_subset.txt";
    {
        std::ofstream out(path);
        out << "# empty file md5\n";
        out << "d41d8cd98f00b204e9800998ecf8427e\n";
        out << "0CC175B9C0F1B6A831C399E269772661\n";
    }

    NsrlLookup nsrl;
    ASSERT_TRUE(nsrl.loadFromFile(path));
    EXPECT_EQ(nsrl.size(), 2u);
    EXPECT_TRUE(nsrl.contains("d41d8cd98f00b204e9800998ecf8427e"));
    EXPECT_TRUE(nsrl.contains("0cc175b9c0f1b6a831c399e269772661"));
    EXPECT_FALSE(nsrl.contains("900150983cd24fb0d6963f7d28e17f72"));
    cleanupNsrl(path);
}

TEST(NsrlLookup, AcceptsCsvFirstColumn) {
    const char* path = "test_nsrl_csv.txt";
    {
        std::ofstream out(path);
        out << "900150983cd24fb0d6963f7d28e17f72,\"abc.txt\",123\n";
    }

    NsrlLookup nsrl;
    ASSERT_TRUE(nsrl.loadFromFile(path));
    EXPECT_EQ(nsrl.size(), 1u);
    EXPECT_TRUE(nsrl.contains("900150983cd24fb0d6963f7d28e17f72"));
    cleanupNsrl(path);
}

TEST(NsrlLookup, RejectsInvalidHashes) {
    NsrlLookup nsrl;
    EXPECT_FALSE(nsrl.contains("not-a-hash"));
    EXPECT_FALSE(nsrl.contains("abc"));
}

TEST(NsrlLookup, OfficialRdsUsesMd5ColumnNotSha1) {
    const char* path = "test_nsrl_rds.txt";
    {
        std::ofstream out(path);
        out << "da39a3ee5e6b4b0d3255bfef95601890afd80709,d41d8cd98f00b204e9800998ecf8427e,00000000\n";
    }

    NsrlLookup nsrl;
    ASSERT_TRUE(nsrl.loadFromFile(path));
    EXPECT_EQ(nsrl.size(), 1u);
    EXPECT_TRUE(nsrl.contains("d41d8cd98f00b204e9800998ecf8427e"));
    cleanupNsrl(path);
}

TEST(NsrlLookup, LoadsListFromNonAsciiUtf8Path) {
    const auto dir = std::filesystem::temp_directory_path() /
                     std::filesystem::u8path("byteback_nsrl_ş_" + std::to_string(bytebackTestPid()));
    std::filesystem::create_directories(dir);
    const auto file = dir / "hashes.txt";
    {
        std::ofstream out(file);
        out << "d41d8cd98f00b204e9800998ecf8427e\n";
    }

    {
        NsrlLookup nsrl;
        EXPECT_TRUE(nsrl.loadFromFile(file.u8string()));
        EXPECT_EQ(nsrl.size(), 1u);
    } // closes the sidecar DB before the folder is removed
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

namespace {
std::string makeSyntheticMd5(uint64_t idx, bool upper) {
    // Mix index into full 128 bits so both hi and lo words are exercised.
    const uint64_t hi = (idx * 0x9e3779b97f4a7c15ULL) ^ 0x123456789abcdef0ULL;
    const uint64_t lo = ((idx + 1ull) * 0xbf58476d1ce4e5b9ULL) ^ 0xfedcba9876543210ULL;
    char buf[33];
    std::snprintf(buf, sizeof(buf), upper ? "%016llX%016llX" : "%016llx%016llx",
                  static_cast<unsigned long long>(hi),
                  static_cast<unsigned long long>(lo));
    return std::string(buf, 32u);
}
} // namespace

TEST(NsrlLookup, FiftyThousandHashesAnd100kLockFreeLookups) {
    const auto path = bytebackTestTemp("byteback_nsrl_50k", ".txt");
    constexpr size_t kCount = 50000u;
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(out.is_open());
        for (size_t i = 0; i < kCount; ++i) {
            out << makeSyntheticMd5(static_cast<uint64_t>(i), (i & 1u) != 0u) << '\n';
        }
    }

    NsrlLookup nsrl;
    ASSERT_TRUE(nsrl.loadFromFile(path.string()));
    EXPECT_EQ(nsrl.size(), kCount);
    EXPECT_TRUE(nsrl.isCompleteInMemory());

    // 50K hits (flipped case to prove case-insensitive zero-alloc parsing) +
    // 50K guaranteed misses = 100K lock-free lookups.
    for (size_t i = 0; i < kCount; ++i) {
        EXPECT_TRUE(nsrl.contains(makeSyntheticMd5(static_cast<uint64_t>(i), (i & 1u) == 0u)));
        EXPECT_FALSE(nsrl.contains(makeSyntheticMd5(static_cast<uint64_t>(kCount + i), false)));
    }
    EXPECT_FALSE(nsrl.contains(""));
    EXPECT_FALSE(nsrl.contains("d41d8cd98f00b204e9800998ecf8427"));   // 31 chars
    EXPECT_FALSE(nsrl.contains("d41d8cd98f00b204e9800998ecf8427e0")); // 33 chars
    EXPECT_FALSE(nsrl.contains("g41d8cd98f00b204e9800998ecf8427e"));  // invalid hex

    nsrl.clear();
    EXPECT_EQ(nsrl.size(), 0u);
    EXPECT_FALSE(nsrl.contains(makeSyntheticMd5(0, false)));

    std::error_code ec;
    std::filesystem::remove(path, ec);
}

TEST(NsrlLookup, DirectNistRdsV3FileTableSqliteInMemoryAndFallback) {
    const auto dbPath = bytebackTestTemp("byteback_nsrl_rdsv3", ".sqlite");
    std::error_code ec;
    std::filesystem::remove(dbPath, ec);

    constexpr size_t kRows = 250u;
    {
        sqlite3* db = nullptr;
        ASSERT_EQ(sqlite3_open(dbPath.string().c_str(), &db), SQLITE_OK);
        ASSERT_EQ(sqlite3_exec(db,
            "CREATE TABLE FILE(sha256 TEXT, sha1 TEXT, md5 TEXT, file_name TEXT);"
            "CREATE INDEX idx_file_md5 ON FILE(md5);"
            "BEGIN;", nullptr, nullptr, nullptr), SQLITE_OK);
        sqlite3_stmt* ins = nullptr;
        ASSERT_EQ(sqlite3_prepare_v2(db, "INSERT INTO FILE(md5, file_name) VALUES(?, ?)", -1, &ins, nullptr),
                  SQLITE_OK);
        for (size_t i = 0; i < kRows; ++i) {
            // Official NIST RDSv3 stores uppercase MD5 hex in FILE.md5.
            const std::string md5 = makeSyntheticMd5(static_cast<uint64_t>(i), true);
            sqlite3_reset(ins);
            sqlite3_bind_text(ins, 1, md5.c_str(), 32, SQLITE_TRANSIENT);
            sqlite3_bind_text(ins, 2, "os.dll", -1, SQLITE_STATIC);
            ASSERT_EQ(sqlite3_step(ins), SQLITE_DONE);
        }
        sqlite3_finalize(ins);
        ASSERT_EQ(sqlite3_exec(db, "COMMIT;", nullptr, nullptr, nullptr), SQLITE_OK);
        sqlite3_close(db);
    }

    // Mode 1: <= maxInMemoryKeys -> complete lock-free sorted 128-bit set in RAM.
    {
        NsrlLookup nsrl;
        ASSERT_TRUE(nsrl.loadFromFile(dbPath.string()));
        EXPECT_TRUE(nsrl.isCompleteInMemory());
        EXPECT_EQ(nsrl.size(), kRows);
        for (size_t i = 0; i < kRows; ++i) {
            EXPECT_TRUE(nsrl.contains(makeSyntheticMd5(static_cast<uint64_t>(i), false)));
            EXPECT_TRUE(nsrl.contains(makeSyntheticMd5(static_cast<uint64_t>(i), true)));
        }
        for (size_t i = kRows; i < kRows + 200u; ++i) {
            EXPECT_FALSE(nsrl.contains(makeSyntheticMd5(static_cast<uint64_t>(i), false)));
        }
    }

    // Mode 2: > maxInMemoryKeys -> lock-free Bloom filter fronting cached prepared SQLite stmt.
    {
        NsrlLookup nsrl;
        nsrl.setMaxInMemoryKeys(16u);
        ASSERT_TRUE(nsrl.loadFromFile(dbPath.string()));
        EXPECT_FALSE(nsrl.isCompleteInMemory());
        EXPECT_EQ(nsrl.size(), kRows);
        for (size_t i = 0; i < kRows; ++i) {
            EXPECT_TRUE(nsrl.contains(makeSyntheticMd5(static_cast<uint64_t>(i), false)));
            EXPECT_TRUE(nsrl.contains(makeSyntheticMd5(static_cast<uint64_t>(i), true)));
        }
        for (size_t i = kRows; i < kRows + 500u; ++i) {
            EXPECT_FALSE(nsrl.contains(makeSyntheticMd5(static_cast<uint64_t>(i), false)));
        }
    }

    std::filesystem::remove(dbPath, ec);
}

TEST(NsrlLookup, ConcurrentFourThreadLookupStress) {
    const auto path = bytebackTestTemp("byteback_nsrl_mt", ".txt");
    constexpr size_t kCount = 10000u;
    std::vector<std::string> hits;
    std::vector<std::string> misses;
    hits.reserve(kCount);
    misses.reserve(kCount);
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(out.is_open());
        for (size_t i = 0; i < kCount; ++i) {
            const std::string h = makeSyntheticMd5(static_cast<uint64_t>(i), false);
            out << h << '\n';
            hits.push_back(makeSyntheticMd5(static_cast<uint64_t>(i), (i % 3u) == 0u));
            misses.push_back(makeSyntheticMd5(static_cast<uint64_t>(kCount + i), false));
        }
    }

    NsrlLookup nsrl;
    ASSERT_TRUE(nsrl.loadFromFile(path.string()));
    ASSERT_TRUE(nsrl.isCompleteInMemory());

    std::atomic<int> failures{0};
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&, t]() {
            for (size_t i = static_cast<size_t>(t); i < kCount; i += 4u) {
                if (!nsrl.contains(hits[i])) failures.fetch_add(1, std::memory_order_relaxed);
                if (nsrl.contains(misses[i])) failures.fetch_add(1, std::memory_order_relaxed);
                if (nsrl.contains("not_a_valid_md5_string_at_all!!!")) {
                    failures.fetch_add(1, std::memory_order_relaxed);
                }
            }
        });
    }
    for (auto& th : threads) th.join();
    EXPECT_EQ(failures.load(), 0);

    std::error_code ec;
    std::filesystem::remove(path, ec);
}
