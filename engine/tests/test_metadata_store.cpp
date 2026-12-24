#include "byteback_db.h"
#include "byteback_io.h"
#include "scan/seed_file_record.h"
#include "sqlite3.h"
#include <gtest/gtest.h>
#include <filesystem>
#include <cstdio>
#include <fstream>
#include <string>
#include <thread>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdlib>

#if defined(_WIN32)
#include <process.h>
#else
#include <unistd.h>
#endif

using namespace byteback;

namespace {
// CA-054: per-process DB name — two concurrent byteback_tests.exe instances
// (multi-lane sweeps share the machine temp dir) used to fight over the fixed
// path: the second open hit a locked/corrupted SQLite file.
int testPid() {
#if defined(_WIN32)
    return ::_getpid();
#else
    return static_cast<int>(::getpid());
#endif
}
} // namespace

class MetadataStoreTest : public ::testing::Test {
protected:
    void SetUp() override {
        path_ = (std::filesystem::temp_directory_path() /
                 ("byteback_meta_test_" + std::to_string(testPid()) + ".db"))
                    .string();
        std::filesystem::remove(path_);
        ASSERT_TRUE(store_.open(path_));
    }
    void TearDown() override {
        store_.close();
        std::filesystem::remove(path_);
    }

    MetadataStore store_;
    std::string path_;
};

TEST_F(MetadataStoreTest, FileRunsRoundTrip) {
    int64_t scanId = store_.createScan(0, "quick", 1000);
    ASSERT_GT(scanId, 0);

    FileRecord r;
    r.id = 0;
    r.parentId = -1;
    r.name = "photo.jpg";
    r.extension = "jpg";
    r.path = "/Users/x/photo.jpg";
    r.sizeBytes = 4096;
    r.startSector = 100;
    r.endSector = 108;
    r.status = 0;
    r.confidence = 90;
    r.category = "Image";
    r.source = "mft";
    r.runs = {{100, 4}, {200, 4}};

    int64_t fileId = store_.insertFile(scanId, r);
    ASSERT_GT(fileId, 0);

    auto page = store_.getFiles(scanId, 0, 10);
    ASSERT_EQ(page.size(), 1u);
    EXPECT_EQ(page[0].name, "photo.jpg");
    ASSERT_EQ(page[0].runs.size(), 2u);
    EXPECT_EQ(page[0].runs[0].startSector, 100u);
    EXPECT_EQ(page[0].runs[1].sectorCount, 4u);
}

TEST_F(MetadataStoreTest, MftRefRoundTrip) {
    int64_t scanId = store_.createScan(0, "quick", 1000);
    ASSERT_GT(scanId, 0);
    FileRecord r;
    r.name = "doc.txt";
    r.source = "ntfs_mft";
    r.status = 0;
    r.mftRef = 42;
    ASSERT_GT(store_.insertFile(scanId, r), 0);
    auto page = store_.getFiles(scanId, 0, 10);
    ASSERT_EQ(page.size(), 1u);
    EXPECT_EQ(page[0].mftRef, 42);
    auto byId = store_.getFileById(page[0].id, scanId);
    EXPECT_EQ(byId.mftRef, 42);
}

TEST_F(MetadataStoreTest, BatchInsertPreservesRuns) {
    int64_t scanId = store_.createScan(1, "deep", 5000);
    std::vector<FileRecord> batch(3);
    for (int i = 0; i < 3; ++i) {
        batch[i].name = "f" + std::to_string(i) + ".bin";
        batch[i].sizeBytes = 512;
        batch[i].runs = {{static_cast<uint64_t>(i * 10), 1}};
        batch[i].status = 0;
    }
    ASSERT_TRUE(store_.insertFilesBatch(scanId, batch));
    EXPECT_EQ(store_.getFileCount(scanId), 3);

    auto files = store_.getFiles(scanId, 0, 10);
    ASSERT_EQ(files.size(), 3u);
    EXPECT_EQ(files[1].runs.front().startSector, 10u);
}

TEST_F(MetadataStoreTest, ScanStateNamedColumns) {
    int64_t scanId = store_.createScan(2, "quick", 800);
    store_.updateScanProgress(scanId, 400);
    store_.incrementRecovered(scanId);

    ScanState st = store_.getScanState(scanId);
    EXPECT_EQ(st.id, scanId);
    EXPECT_EQ(st.driveIndex, 2);
    EXPECT_EQ(st.scanType, "quick");
    EXPECT_EQ(st.totalSectors, 800u);
    EXPECT_EQ(st.scannedSectors, 400u);
    EXPECT_EQ(st.recoveredFiles, 1);
    EXPECT_EQ(st.status, 0);
}

TEST_F(MetadataStoreTest, CaseDbUsesWalFullSync) {
    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open(path_.c_str(), &db), SQLITE_OK);
    sqlite3_stmt* stmt = nullptr;
    ASSERT_EQ(sqlite3_prepare_v2(db, "PRAGMA synchronous;", -1, &stmt, nullptr), SQLITE_OK);
    ASSERT_EQ(sqlite3_step(stmt), SQLITE_ROW);
    EXPECT_EQ(sqlite3_column_int(stmt, 0), 2);
    sqlite3_finalize(stmt);
    ASSERT_EQ(sqlite3_prepare_v2(db, "PRAGMA journal_mode;", -1, &stmt, nullptr), SQLITE_OK);
    ASSERT_EQ(sqlite3_step(stmt), SQLITE_ROW);
    const unsigned char* mode = sqlite3_column_text(stmt, 0);
    ASSERT_NE(mode, nullptr);
    EXPECT_STRCASEEQ(reinterpret_cast<const char*>(mode), "wal");
    sqlite3_finalize(stmt);
    sqlite3_close(db);

    // Concurrent opens of one scan db must wait for a writer instead of
    // failing their pragma/DDL writes immediately. Hold an IMMEDIATE write
    // transaction on an independent connection, release it shortly after the
    // open starts, and require the open both to succeed and to have waited.
    store_.close();
    std::filesystem::remove(path_);
    std::filesystem::remove(path_ + "-wal");
    std::filesystem::remove(path_ + "-shm");

    sqlite3* blocker = nullptr;
    ASSERT_EQ(sqlite3_open(path_.c_str(), &blocker), SQLITE_OK);
    // Match production overlap shape: the database already exists in WAL mode
    // and the contender holds a real write transaction. BEGIN IMMEDIATE alone
    // against a zero-byte rollback-mode database is a different locking edge.
    ASSERT_EQ(sqlite3_exec(blocker, "PRAGMA journal_mode=WAL;", nullptr, nullptr, nullptr), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(blocker, "CREATE TABLE lock_probe(x);", nullptr, nullptr, nullptr), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(blocker, "BEGIN IMMEDIATE;", nullptr, nullptr, nullptr), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(blocker, "INSERT INTO lock_probe VALUES (1);", nullptr, nullptr, nullptr), SQLITE_OK);

    std::atomic<bool> committed{false};
    std::atomic<int> commitRc{SQLITE_ERROR};
    std::thread committer([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
        commitRc.store(sqlite3_exec(blocker, "COMMIT;", nullptr, nullptr, nullptr));
        committed.store(true);
    });
    const auto started = std::chrono::steady_clock::now();
    const bool opened = store_.open(path_);
    const auto waited = std::chrono::steady_clock::now() - started;
    committer.join();
    sqlite3_close(blocker);

    EXPECT_TRUE(committed);
    EXPECT_EQ(commitRc.load(), SQLITE_OK);
    EXPECT_TRUE(opened) << "open lost the write lock instead of waiting for the contending writer";
    EXPECT_GE(std::chrono::duration_cast<std::chrono::milliseconds>(waited).count(), 200)
        << "open did not wait for the contending writer";
}

// Audit Faz 2: measure WAL insert cost FULL vs pre-remediation NORMAL baseline.
// Default 25k rows (FTS triggers on); set BYTEBACK_WAL_EVAL_ROWS=2000000 for full audit scale.
namespace {
double runWalEvalWorkload(int syncMode, size_t rowCount) {
    constexpr size_t kBatch = 500;
    const std::string path =
        (std::filesystem::temp_directory_path() /
         ("byteback_wal_eval_" + std::to_string(testPid()) + "_" + std::to_string(syncMode) + ".db"))
            .string();
    std::filesystem::remove(path);
    MetadataStore store;
    if (!store.open(path)) return -1.0;
    if (syncMode != 2 && !store.setSynchronousMode(syncMode)) return -1.0;
    const int64_t scanId = store.createScan(0, "deep", 2'000'000);
    if (scanId <= 0) return -1.0;

    std::vector<FileRecord> batch(kBatch);
    for (size_t i = 0; i < kBatch; ++i) {
        batch[i].status = 0;
        batch[i].source = "ntfs_mft";
        batch[i].category = "Other";
        batch[i].sizeBytes = 4096;
        batch[i].runs = {{static_cast<uint64_t>(i), 8}};
    }

    const auto t0 = std::chrono::steady_clock::now();
    for (size_t off = 0; off < rowCount; off += kBatch) {
        for (size_t i = 0; i < kBatch; ++i) {
            batch[i].name = "mft_" + std::to_string(off + i) + ".bin";
            batch[i].path = "/vol/" + batch[i].name;
            batch[i].extension = "bin";
        }
        if (!store.insertFilesBatch(scanId, batch)) return -1.0;
    }
    const auto t1 = std::chrono::steady_clock::now();
    if (store.getFileCount(scanId) != static_cast<int64_t>(rowCount)) return -1.0;

    store.close();
    std::filesystem::remove(path);
    return std::chrono::duration<double>(t1 - t0).count();
}
} // namespace

TEST(MetadataStoreWalEval, WalSyncFullVsNormalBulkInsertEvaluation) {
    const size_t rowCount = []() -> size_t {
        if (const char* env = std::getenv("BYTEBACK_WAL_EVAL_ROWS")) {
            return static_cast<size_t>(std::stoull(env));
        }
        return 25000u;
    }();

    const double normalSec = runWalEvalWorkload(1, rowCount);
    const double fullSec = runWalEvalWorkload(2, rowCount);
    ASSERT_GT(normalSec, 0.0);
    ASSERT_GT(fullSec, 0.0);
    const double ratio = fullSec / normalSec;

    RecordProperty("wal_eval_rows", static_cast<int>(rowCount));
    RecordProperty("wal_normal_sec", normalSec);
    RecordProperty("wal_full_sec", fullSec);
    RecordProperty("wal_full_over_normal", ratio);

    // ponytail: ratio not a product SLA — generous ceiling catches pathological regression only
    EXPECT_LT(ratio, 25.0);
}

TEST_F(MetadataStoreTest, SearchFilesFindsByName) {
    int64_t scanId = store_.createScan(0, "quick", 100);
    FileRecord a;
    a.name = "fatura_ocak.pdf";
    a.path = "/docs/fatura_ocak.pdf";
    a.extension = "pdf";
    a.sizeBytes = 100;
    a.status = 0;
    store_.insertFile(scanId, a);

    FileRecord b;
    b.name = "rapor.docx";
    b.path = "/docs/rapor.docx";
    b.sizeBytes = 200;
    b.status = 0;
    store_.insertFile(scanId, b);

    auto hits = store_.searchFiles(scanId, "fatura", 0, 10, false);
    ASSERT_EQ(hits.size(), 1u);
    EXPECT_EQ(hits[0].name, "fatura_ocak.pdf");
}

TEST_F(MetadataStoreTest, SearchFilesRegexMode) {
    int64_t scanId = store_.createScan(0, "quick", 100);
    FileRecord r;
    r.name = "IMG_2024_001.JPG";
    r.path = "/photos";
    r.sizeBytes = 1;
    r.status = 0;
    store_.insertFile(scanId, r);

    auto hits = store_.searchFiles(scanId, R"(IMG_\d+)", 0, 10, true);
    ASSERT_EQ(hits.size(), 1u);
}

TEST_F(MetadataStoreTest, SearchFilesRegexReDoSPatternRejected) {
    int64_t scanId = store_.createScan(0, "quick", 100);
    FileRecord r;
    r.name = "aaaaaaa.txt";
    r.path = "/x";
    r.sizeBytes = 1;
    r.status = 0;
    store_.insertFile(scanId, r);

    auto hits = store_.searchFiles(scanId, "(a+)+$", 0, 10, true);
    EXPECT_TRUE(hits.empty());
    EXPECT_EQ(store_.searchFilesCount(scanId, "(a+)+$", true), 0);
}

TEST_F(MetadataStoreTest, CorruptRunsJsonYieldsEmptyRuns) {
    int64_t scanId = store_.createScan(0, "quick", 100);
    FileRecord r;
    r.name = "x.bin";
    r.sizeBytes = 1;
    r.status = 0;
    int64_t fileId = store_.insertFile(scanId, r);
    ASSERT_GT(fileId, 0);

    store_.close();
    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open(path_.c_str(), &db), SQLITE_OK);
    sqlite3_exec(db, "DROP TRIGGER IF EXISTS files_fts_au;", nullptr, nullptr, nullptr);
    std::string sql = "UPDATE files SET runs_json='[[oops]]' WHERE scan_id=" + std::to_string(scanId);
    char* errMsg = nullptr;
    int rc = sqlite3_exec(db, sql.c_str(), nullptr, nullptr, &errMsg);
    ASSERT_EQ(rc, SQLITE_OK) << (errMsg ? errMsg : "unknown");
    if (errMsg) sqlite3_free(errMsg);
    sqlite3_close(db);
    std::filesystem::remove(path_ + "-wal");
    std::filesystem::remove(path_ + "-shm");

    ASSERT_TRUE(store_.open(path_));
    auto files = store_.getFiles(scanId, 0, 1);
    ASSERT_EQ(files.size(), 1u);
    EXPECT_TRUE(files[0].runs.empty());
}

TEST_F(MetadataStoreTest, InsertFilesBatchFailsWhenClosed) {
    store_.close();
    FileRecord r;
    r.name = "x.bin";
    EXPECT_FALSE(store_.insertFilesBatch(1, {r}));
}

TEST_F(MetadataStoreTest, ResidentBlobRoundTrip) {
    int64_t scanId = store_.createScan(0, "quick", 10);
    FileRecord r;
    r.name = "tiny.txt";
    r.sizeBytes = 4;
    r.source = "ntfs_mft";
    r.residentData = {'a', 'b', 'c', 'd'};
    int64_t id = store_.insertFile(scanId, r);
    ASSERT_GT(id, 0);
    auto loaded = store_.getFileById(id, scanId);
    ASSERT_EQ(loaded.residentData.size(), 4u);
    EXPECT_EQ(loaded.residentData[0], 'a');
    EXPECT_EQ(loaded.residentData[3], 'd');
}

TEST_F(MetadataStoreTest, GetFileByIdHonorsScanId) {
    int64_t scanId = store_.createScan(0, "quick", 10);
    FileRecord r;
    r.name = "a.bin";
    r.sizeBytes = 1;
    int64_t id = store_.insertFile(scanId, r);
    ASSERT_GT(id, 0);
    EXPECT_EQ(store_.getFileById(id, scanId).name, "a.bin");
    EXPECT_EQ(store_.getFileById(id, scanId + 99).id, -1);
}

TEST_F(MetadataStoreTest, ScanCheckpointAndPartitionPersist) {
    int64_t scanId = store_.createScan(1, "deep", 1000);
    ASSERT_TRUE(store_.setScanPartition(scanId, 2048, 4096));
    ASSERT_TRUE(store_.updateScanCheckpoint(scanId, true, 512));

    ScanState st = store_.getScanState(scanId);
    EXPECT_EQ(st.partitionStartSector, 2048);
    EXPECT_EQ(st.partitionSizeSectors, 4096u);
    EXPECT_TRUE(st.metadataComplete);
    EXPECT_EQ(st.carveResumeSector, 512u);
}

TEST_F(MetadataStoreTest, ScanVolumeBindingPersists) {
    int64_t scanId = store_.createScan(1, "deep", 1000);
    ASSERT_TRUE(store_.setScanVolumeBinding(scanId, "\\\\.\\E:", {5, 6, 5, -1}));
    ScanState st = store_.getScanState(scanId);
    EXPECT_EQ(st.volumePath, "\\\\.\\E:");
    ASSERT_EQ(st.evidenceDisks.size(), 2u);
    EXPECT_EQ(st.evidenceDisks[0], 5);
    EXPECT_EQ(st.evidenceDisks[1], 6);
}

TEST_F(MetadataStoreTest, IntegrityChecksumRoundTrip) {
    int64_t scanId = store_.createScan(0, "quick", 10);
    FileRecord r;
    r.name = "refs.bin";
    r.sizeBytes = 64;
    r.source = "refs";
    r.integrityChecksum = 0xDEADBEEFCAFEBABEULL;
    int64_t id = store_.insertFile(scanId, r);
    ASSERT_GT(id, 0);
    auto loaded = store_.getFileById(id, scanId);
    EXPECT_EQ(loaded.integrityChecksum, r.integrityChecksum);
}

TEST_F(MetadataStoreTest, ConcurrentInsertAndReadDoesNotCrash) {
    int64_t scanId = store_.createScan(0, "deep", 100);
    ASSERT_GT(scanId, 0);
    std::thread writer([&] {
        for (int i = 0; i < 80; ++i) {
            FileRecord r;
            r.name = "n" + std::to_string(i);
            r.status = 1;
            r.sizeBytes = 1;
            store_.insertFile(scanId, r);
        }
    });
    std::thread reader([&] {
        for (int i = 0; i < 80; ++i) {
            (void)store_.getFileCount(scanId);
            (void)store_.getFiles(scanId, 0, 10);
        }
    });
    writer.join();
    reader.join();
    EXPECT_EQ(store_.getFileCount(scanId), 80);
}

TEST_F(MetadataStoreTest, DeletedFilterIsNotPageLocal) {
    int64_t scanId = store_.createScan(0, "quick", 100);
    ASSERT_GT(scanId, 0);
    std::vector<FileRecord> batch;
    for (int i = 0; i < 600; ++i) {
        FileRecord r;
        r.name = "sys" + std::to_string(i) + ".dll";
        r.status = 1;
        r.category = "Executable";
        r.sizeBytes = 10;
        batch.push_back(r);
    }
    FileRecord gone;
    gone.name = "photo.jpg";
    gone.status = 0;
    gone.category = "Image";
    gone.sizeBytes = 99;
    batch.push_back(gone);
    ASSERT_TRUE(store_.insertFilesBatch(scanId, batch));

    FileListFilter deleted;
    deleted.status = 0;
    EXPECT_EQ(store_.getFileCount(scanId, deleted), 1);
    auto page = store_.getFiles(scanId, 0, 10, deleted);
    ASSERT_EQ(page.size(), 1u);
    EXPECT_EQ(page[0].name, "photo.jpg");

    FileListFilter images;
    images.category = "Image";
    EXPECT_EQ(store_.getFileCount(scanId, images), 1);

    FileListFilter byName;
    byName.query = "photo";
    byName.status = 0;
    auto hits = store_.getFiles(scanId, 0, 10, byName);
    ASSERT_EQ(hits.size(), 1u);
}

TEST_F(MetadataStoreTest, CarvedFilterAndDuplicateToggle) {
    int64_t scanId = store_.createScan(0, "deep", 100);
    ASSERT_GT(scanId, 0);
    FileRecord mft;
    mft.name = "a.jpg";
    mft.status = 0;
    mft.source = "ntfs_mft";
    FileRecord carved;
    carved.name = "carve.bin";
    carved.status = 0;
    carved.source = "carver";
    FileRecord dup;
    dup.name = "carve.bin";
    dup.status = 0;
    dup.source = "carver_duplicate";
    FileRecord disc;
    disc.name = "hint";
    disc.status = 0;
    disc.source = "ntfs_recycle_meta";
    ASSERT_TRUE(store_.insertFilesBatch(scanId, {mft, carved, dup, disc}));

    FileListFilter deleted;
    deleted.status = 0;
    deleted.includeDuplicates = false;
    deleted.includeDiscovery = false;
    EXPECT_EQ(store_.getFileCount(scanId, deleted), 2);

    FileListFilter carvedOnly;
    carvedOnly.sourceLike = "carver%";
    carvedOnly.includeDuplicates = false;
    carvedOnly.includeDiscovery = false;
    EXPECT_EQ(store_.getFileCount(scanId, carvedOnly), 1);
    auto page = store_.getFiles(scanId, 0, 10, carvedOnly);
    ASSERT_EQ(page.size(), 1u);
    EXPECT_EQ(page[0].source, "carver");

    FileListFilter deletedMetaOnly = deleted;
    deletedMetaOnly.sourceNotLike = "carver%";
    EXPECT_EQ(store_.getFileCount(scanId, deletedMetaOnly), 1);

    FileListFilter withDup = carvedOnly;
    withDup.includeDuplicates = true;
    EXPECT_EQ(store_.getFileCount(scanId, withDup), 2);

    auto summary = store_.getScanSummary(scanId);
    EXPECT_EQ(summary.deletedFiles, 1); // metadata deleted only — carve excluded
    EXPECT_EQ(summary.carvedFiles, 1);  // carver only; duplicate not counted as unique carve
    EXPECT_EQ(summary.totalFiles, 3);   // mft + carve + dup; discovery hidden
}

TEST_F(MetadataStoreTest, SourceLikeEscapesUnderscoreWildcard) {
    int64_t scanId = store_.createScan(0, "quick", 100);
    FileRecord exact;
    exact.name = "mft-unread.bin";
    exact.status = 0;
    exact.source = "ntfs_mft_unread";
    FileRecord spoof;
    spoof.name = "spoof.bin";
    spoof.status = 0;
    spoof.source = "ntfsXmftXunread";
    FileRecord hfs;
    hfs.name = "hfs.bin";
    hfs.status = 0;
    hfs.source = "hfs_catalog_unread";
    ASSERT_TRUE(store_.insertFilesBatch(scanId, {exact, spoof, hfs}));

    FileListFilter exactLike;
    exactLike.sourceLike = "ntfs_mft_unread";
    exactLike.includeDiscovery = true;
    EXPECT_EQ(store_.getFileCount(scanId, exactLike), 1);
    auto page = store_.getFiles(scanId, 0, 10, exactLike);
    ASSERT_EQ(page.size(), 1u);
    EXPECT_EQ(page[0].source, "ntfs_mft_unread");

    FileListFilter hfsLike;
    hfsLike.sourceLike = "hfs_%_unread";
    hfsLike.includeDiscovery = true;
    EXPECT_EQ(store_.getFileCount(scanId, hfsLike), 1);
    auto hfsPage = store_.getFiles(scanId, 0, 10, hfsLike);
    ASSERT_EQ(hfsPage.size(), 1u);
    EXPECT_EQ(hfsPage[0].source, "hfs_catalog_unread");
}

TEST_F(MetadataStoreTest, ReclaimOrphanRunningMarksPaused) {
    int64_t running = store_.createScan(0, "deep", 1000);
    int64_t done = store_.createScan(1, "quick", 100);
    ASSERT_TRUE(store_.completeScan(done, 1));
    EXPECT_EQ(store_.getScanState(running).status, 0);
    EXPECT_EQ(store_.reclaimOrphanRunningScans(), 1);
    EXPECT_EQ(store_.getScanState(running).status, 4);
    EXPECT_EQ(store_.getScanState(done).status, 1);
    EXPECT_EQ(store_.reclaimOrphanRunningScans(), 0);
}

TEST_F(MetadataStoreTest, MetadataCheckpointDoesNotPolluteCarveResume) {
    int64_t scanId = store_.createScan(0, "deep", 10'000);
    ASSERT_TRUE(store_.updateScanProgress(scanId, 5000));
    ASSERT_TRUE(store_.updateScanCheckpoint(scanId, false, 0));
    auto st = store_.getScanState(scanId);
    EXPECT_FALSE(st.metadataComplete);
    EXPECT_EQ(st.carveResumeSector, 0u);
    EXPECT_EQ(st.scannedSectors, 5000u);
}

TEST_F(MetadataStoreTest, ReclaimOrphanDeepWithoutMetadataStaysPaused) {
    int64_t deep = store_.createScan(0, "deep", 100);
    ASSERT_TRUE(store_.updateScanProgress(deep, 100));
    EXPECT_EQ(store_.reclaimOrphanRunningScans(), 1);
    EXPECT_EQ(store_.getScanState(deep).status, 4);
}

TEST_F(MetadataStoreTest, ReclaimOrphanRunningMarksCompleteWhenFull) {
    int64_t full = store_.createScan(0, "deep", 100);
    ASSERT_TRUE(store_.updateScanProgress(full, 100));
    ASSERT_TRUE(store_.updateScanCheckpoint(full, true, 0));
    EXPECT_EQ(store_.reclaimOrphanRunningScans(), 1);
    EXPECT_EQ(store_.getScanState(full).status, 1);
}

TEST_F(MetadataStoreTest, ClearAllScanDataRemovesScans) {
    int64_t scanId = store_.createScan(0, "quick", 10);
    FileRecord f;
    f.name = "a.txt";
    f.path = "/a.txt";
    ASSERT_TRUE(store_.insertFile(scanId, f));
    ASSERT_TRUE(store_.clearAllScanData());
    EXPECT_EQ(store_.getLatestScanId(), -1);
    EXPECT_EQ(store_.getLatestUsableScanId(), -1);
    EXPECT_EQ(store_.getFileCount(scanId), 0);
}

// A scan resumed in its metadata phase walks the file tables again; its old
// rows must go first or every file is listed twice. Other scans stay intact.
TEST_F(MetadataStoreTest, ClearScanRecordsDropsOnlyThatScansRows) {
    const int64_t a = store_.createScan(0, "deep", 10);
    const int64_t b = store_.createScan(1, "deep", 10);
    FileRecord f;
    f.name = "kept.txt";
    f.path = "/kept.txt";
    f.source = "ntfs_mft";
    ASSERT_TRUE(store_.insertFilesBatch(a, {f, f}));
    ASSERT_TRUE(store_.insertFilesBatch(b, {f}));
    TimelineEvent ev{};
    ev.timestamp = 1;
    ev.eventType = "create";
    ev.fileName = "kept.txt";
    ev.source = "usn_journal";
    ASSERT_TRUE(store_.appendTimelineEventsBatch(a, {ev}));
    ASSERT_TRUE(store_.appendTimelineEventsBatch(b, {ev}));

    ASSERT_TRUE(store_.clearScanRecords(a));

    EXPECT_EQ(store_.getFileCount(a), 0);
    EXPECT_EQ(store_.getTimelineEventCount(a), 0);
    EXPECT_EQ(store_.getFileCount(b), 1);
    EXPECT_EQ(store_.getTimelineEventCount(b), 1);
    EXPECT_EQ(store_.getScanState(a).id, a); // the scan row itself survives
    // Name search (FTS) must not keep ghosts of the removed rows.
    EXPECT_TRUE(store_.searchFiles(a, "kept", 0, 10, false).empty());
    EXPECT_EQ(store_.searchFiles(b, "kept", 0, 10, false).size(), 1u);
}

// Databases created before the trigger fix still carry the old trigger body;
// opening them must repair it, or no row of `files` can ever be deleted.
TEST_F(MetadataStoreTest, ClearScanRecordsWorksOnDatabaseWithLegacyFtsTrigger) {
    const int64_t scanId = store_.createScan(0, "deep", 10);
    FileRecord f;
    f.name = "old.txt";
    f.path = "/old.txt";
    f.source = "ntfs_mft";
    ASSERT_TRUE(store_.insertFilesBatch(scanId, {f}));
    store_.close();

    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open(path_.c_str(), &db), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(db,
        "DROP TRIGGER IF EXISTS files_fts_ad;"
        "CREATE TRIGGER files_fts_ad AFTER DELETE ON files BEGIN "
        "INSERT INTO files_fts(files_fts, rowid, scan_id, name, path, extension) "
        "VALUES('delete', old.id, old.scan_id, old.name, old.path, old.extension); END;",
        nullptr, nullptr, nullptr), SQLITE_OK);
    sqlite3_close(db);

    ASSERT_TRUE(store_.open(path_));
    EXPECT_TRUE(store_.clearScanRecords(scanId));
    EXPECT_EQ(store_.getFileCount(scanId), 0);
}

TEST_F(MetadataStoreTest, GetLatestUsableScanIdPrefersPausedOrComplete) {
    int64_t failed = store_.createScan(0, "quick", 10);
    ASSERT_TRUE(store_.completeScan(failed, 3));
    int64_t paused = store_.createScan(1, "deep", 100);
    ASSERT_TRUE(store_.completeScan(paused, 4));
    EXPECT_EQ(store_.getLatestUsableScanId(), paused);
}

TEST_F(MetadataStoreTest, SizeAndDateFilters) {
    int64_t scanId = store_.createScan(0, "deep", 100);
    auto rec = [&](const char* name, uint64_t sz, int64_t mod) {
        FileRecord r; r.id = 0; r.parentId = -1; r.name = name;
        r.sizeBytes = sz; r.startSector = 10; r.endSector = 12;
        r.status = 0; r.confidence = 80; r.source = "mft";
        r.modifiedAt = mod; r.createdAt = mod;
        return r;
    };
    std::vector<FileRecord> batch = {
        rec("small_new.bin", 100, 1700000000),
        rec("big_new.bin", 9000000, 1700000100),
        rec("big_old.bin", 9000000, 1600000000),
    };
    ASSERT_TRUE(store_.insertFilesBatch(scanId, batch));

    FileListFilter f;
    f.sizeMin = 1000;
    EXPECT_EQ(store_.getFileCount(scanId, f), 2);

    f = FileListFilter{}; f.sizeMax = 1000;
    EXPECT_EQ(store_.getFileCount(scanId, f), 1);

    f = FileListFilter{}; f.sizeMin = 1000; f.sizeMax = 10000000;
    EXPECT_EQ(store_.getFileCount(scanId, f), 2);

    f = FileListFilter{}; f.dateFrom = 1650000000;
    EXPECT_EQ(store_.getFileCount(scanId, f), 2);

    f = FileListFilter{}; f.dateTo = 1650000000;
    EXPECT_EQ(store_.getFileCount(scanId, f), 1);

    // created_at fallback: zero modified_at must fall back to created_at.
    FileRecord fb = rec("fb.bin", 500, 0);
    fb.createdAt = 1700000500;
    ASSERT_TRUE(store_.insertFile(scanId, fb));
    f = FileListFilter{}; f.dateFrom = 1650000000;
    EXPECT_EQ(store_.getFileCount(scanId, f), 3);
}

// Negative LIMIT in SQLite means "no upper bound" — an IPC caller passing a
// wrapped negative (e.g. JS 3e9 -> Int32) would materialize the whole table.
TEST_F(MetadataStoreTest, GetFilesNegativeLimitReturnsNoRows) {
    int64_t scanId = store_.createScan(0, "quick", 10);
    std::vector<FileRecord> batch(3);
    for (int i = 0; i < 3; ++i) {
        batch[i].name = "f" + std::to_string(i);
        batch[i].status = 0;
    }
    ASSERT_TRUE(store_.insertFilesBatch(scanId, batch));

    EXPECT_TRUE(store_.getFiles(scanId, 0, -1).empty());
    EXPECT_EQ(store_.getFiles(scanId, -5, 10).size(), 3u); // negative offset clamps to 0
}

TEST_F(MetadataStoreTest, TimelineNegativeLimitReturnsNoRows) {
    int64_t scanId = store_.createScan(0, "quick", 10);
    TimelineEvent ev;
    ev.eventType = "create";
    ev.fileName = "a.txt";
    ASSERT_GT(store_.insertTimelineEvent(scanId, ev), 0);
    ASSERT_GT(store_.insertTimelineEvent(scanId, ev), 0);

    EXPECT_TRUE(store_.getTimelineEvents(scanId, 0, -1).empty());
}

// Hunt: carve_only sets metadata_complete early (checkpoint fires as soon as
// carving starts). An orphaned carve_only scan mid-carve must stay paused, not
// be marked complete; one that actually reached total is complete.
TEST_F(MetadataStoreTest, CarveOnlyOrphanMidCarveStaysPaused) {
    int64_t mid = store_.createScan(0, "carve_only", 0);
    ASSERT_TRUE(store_.setScanTotalSectors(mid, 100));
    ASSERT_TRUE(store_.updateScanCheckpoint(mid, true, 40)); // carve started
    ASSERT_TRUE(store_.updateScanProgress(mid, 50));          // halfway

    int64_t done = store_.createScan(0, "carve_only", 0);
    ASSERT_TRUE(store_.setScanTotalSectors(done, 100));
    ASSERT_TRUE(store_.updateScanCheckpoint(done, true, 100));
    ASSERT_TRUE(store_.updateScanProgress(done, 100));

    EXPECT_EQ(store_.reclaimOrphanRunningScans(), 2);
    EXPECT_EQ(store_.getScanState(mid).status, 4);
    EXPECT_EQ(store_.getScanState(done).status, 1);
}

// Failed batch must not leave an open transaction that breaks the next batch.
TEST_F(MetadataStoreTest, BatchInsertStepFailureLeavesNoOpenTransaction) {
    int64_t scanId = store_.createScan(0, "quick", 10);
    FileRecord r;
    r.name = "x.bin";
    r.status = 0;
    ASSERT_FALSE(store_.insertFilesBatch(scanId + 999, {r})); // FK violation

    FileRecord ok = r;
    ok.name = "ok.bin";
    ASSERT_TRUE(store_.insertFilesBatch(scanId, {ok}));
    EXPECT_EQ(store_.getFileCount(scanId), 1);
}

// Schema stamping: open() is idempotent and upgrades a v2 database in place.
TEST_F(MetadataStoreTest, OpenUpgradesV2AndIsIdempotent) {
    int64_t scanId = store_.createScan(0, "quick", 10);
    FileRecord r;
    r.name = "keep.bin";
    r.status = 0;
    ASSERT_TRUE(store_.insertFile(scanId, r));
    store_.close();

    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open(path_.c_str(), &db), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(db, "PRAGMA user_version=2;", nullptr, nullptr, nullptr), SQLITE_OK);
    sqlite3_close(db);

    for (int i = 0; i < 2; ++i) { // migrate once, reopen again: both must hold
        ASSERT_TRUE(store_.open(path_)) << "open pass " << i;
        EXPECT_EQ(store_.getFileCount(scanId), 1);
        EXPECT_EQ(store_.getScanState(scanId).status, 0);

        sqlite3* chk = nullptr;
        ASSERT_EQ(sqlite3_open(path_.c_str(), &chk), SQLITE_OK);
        sqlite3_stmt* ver = nullptr;
        ASSERT_EQ(sqlite3_prepare_v2(chk, "PRAGMA user_version;", -1, &ver, nullptr), SQLITE_OK);
        ASSERT_EQ(sqlite3_step(ver), SQLITE_ROW);
        EXPECT_EQ(sqlite3_column_int(ver, 0), 4);
        sqlite3_finalize(ver);
        sqlite3_close(chk);
        store_.close();
    }
}

// FTS5 query building must tolerate embedded double quotes (graceful fallback,
// never a crash / never a full-table dump).
TEST_F(MetadataStoreTest, SearchFilesEmbeddedDoubleQuote) {
    int64_t scanId = store_.createScan(0, "quick", 10);
    FileRecord q;
    q.name = "say\"hi.txt";
    q.path = "/docs/say\"hi.txt";
    q.status = 0;
    ASSERT_TRUE(store_.insertFile(scanId, q));
    FileRecord plain;
    plain.name = "plain.txt";
    plain.path = "/docs/plain.txt";
    plain.status = 0;
    ASSERT_TRUE(store_.insertFile(scanId, plain));

    auto hits = store_.searchFiles(scanId, "say\"hi", 0, 10, false);
    ASSERT_EQ(hits.size(), 1u);
    EXPECT_EQ(hits[0].name, "say\"hi.txt");

    // A lone quote is a legal substring: matches only the quoted name, no crash.
    auto lone = store_.searchFiles(scanId, "\"", 0, 10, false);
    ASSERT_EQ(lone.size(), 1u);
    EXPECT_EQ(lone[0].name, "say\"hi.txt");
    EXPECT_EQ(store_.searchFilesCount(scanId, "\"", false), 1);
}

// P0-6: content hash must survive a DB round trip.
TEST_F(MetadataStoreTest, ContentHashRoundTrip) {
    int64_t scanId = store_.createScan(0, "quick", 10);
    FileRecord r;
    r.name = "dup.bin";
    r.sizeBytes = 128;
    r.source = "carver";
    r.contentHash = "abc123";
    int64_t id = store_.insertFile(scanId, r);
    ASSERT_GT(id, 0);

    auto loaded = store_.getFileById(id, scanId);
    EXPECT_EQ(loaded.contentHash, "abc123");

    auto page = store_.getFiles(scanId, 0, 10);
    ASSERT_EQ(page.size(), 1u);
    EXPECT_EQ(page[0].contentHash, "abc123");
}

TEST_F(MetadataStoreTest, ContentHashWriteIsIdempotent) {
    int64_t scanId = store_.createScan(0, "quick", 10);
    FileRecord r;
    r.name = "meta.bin";
    r.sizeBytes = 5;
    r.source = "ntfs_mft";
    r.residentData = {'h', 'e', 'l', 'l', 'o'};
    int64_t id = store_.insertFile(scanId, r);
    ASSERT_GT(id, 0);
    ASSERT_TRUE(store_.trySetContentHash(id, "aa"));
    EXPECT_EQ(store_.getFileById(id, scanId).contentHash, "aa");
    EXPECT_FALSE(store_.trySetContentHash(id, "bb")) << "second write must not replace";
    EXPECT_EQ(store_.getFileById(id, scanId).contentHash, "aa");
}

TEST_F(MetadataStoreTest, HashEmptyResidentGroupsSamePayload) {
    int64_t scanId = store_.createScan(0, "quick", 10);
    const std::vector<uint8_t> payload = {'h', 'e', 'l', 'l', 'o'};
    FileRecord a;
    a.name = "from-mft.txt";
    a.sizeBytes = payload.size();
    a.source = "ntfs_mft";
    a.residentData = payload;
    FileRecord b;
    b.name = "from-carve.txt";
    b.sizeBytes = payload.size();
    b.source = "carver";
    b.residentData = payload;
    FileRecord c;
    c.name = "other.txt";
    c.sizeBytes = 3;
    c.source = "ntfs_mft";
    c.residentData = {'n', 'o', 'p'};
    ASSERT_GT(store_.insertFile(scanId, a), 0);
    ASSERT_GT(store_.insertFile(scanId, b), 0);
    ASSERT_GT(store_.insertFile(scanId, c), 0);

    EXPECT_EQ(store_.hashEmptyContent(scanId, nullptr), 3);
    EXPECT_EQ(store_.hashEmptyContent(scanId, nullptr), 0) << "idempotent: already hashed";

    auto page = store_.getFiles(scanId, 0, 10);
    ASSERT_EQ(page.size(), 3u);
    std::string shared;
    int twins = 0;
    for (const auto& f : page) {
        EXPECT_FALSE(f.contentHash.empty());
        if (f.name != "other.txt" && f.contentGroupSize == 2) {
            ++twins;
            shared = f.contentHash;
        }
    }
    EXPECT_EQ(twins, 2);
    EXPECT_FALSE(shared.empty());
    for (const auto& f : page) {
        if (f.name == "other.txt") EXPECT_EQ(f.contentGroupSize, 1);
    }
}

TEST_F(MetadataStoreTest, HashEmptyRunsFromReader) {
    int64_t scanId = store_.createScan(0, "quick", 10);
    std::vector<uint8_t> img(512, 0);
    img[0] = 'h'; img[1] = 'e'; img[2] = 'l'; img[3] = 'l'; img[4] = 'o';
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    FileRecord r;
    r.name = "run.bin";
    r.sizeBytes = 5;
    r.source = "ntfs_mft";
    r.runs = {{0, 1}};
    ASSERT_GT(store_.insertFile(scanId, r), 0);
    EXPECT_EQ(store_.hashEmptyContent(scanId, &reader), 1);
    auto loaded = store_.getFiles(scanId, 0, 10);
    ASSERT_EQ(loaded.size(), 1u);
    EXPECT_EQ(loaded[0].contentHash, "5d41402abc4b2a76b9719d911017c592");
    EXPECT_EQ(store_.hashEmptyContent(scanId, &reader), 0);
}

// CA-036: the batched timeline insert must persist every event, in order,
// through one transaction — the per-record path paid a prepared statement
// per event and dominated scan finalize on journal-heavy volumes.
TEST_F(MetadataStoreTest, TimelineBatchInsertPreservesOrderAndContent) {
    int64_t scanId = store_.createScan(0, "deep", 1000);
    ASSERT_GT(scanId, 0);

    std::vector<TimelineEvent> events;
    events.reserve(5000);
    for (int i = 0; i < 5000; ++i) {
        TimelineEvent ev;
        ev.timestamp = 1600000000 + i; // increasing: ORDER BY == insertion order
        ev.eventType = (i % 2 == 0) ? "create" : "delete";
        ev.fileName = "file_" + std::to_string(i) + ".bin";
        ev.mftRef = static_cast<uint64_t>(i + 1);
        ev.source = "usn_journal";
        events.push_back(ev);
    }

    ASSERT_TRUE(store_.appendTimelineEventsBatch(scanId, events));
    EXPECT_EQ(store_.getTimelineEventCount(scanId), 5000);

    for (int off = 0; off < 5000; off += 1000) {
        auto page = store_.getTimelineEvents(scanId, off, 1000);
        ASSERT_EQ(page.size(), 1000u);
        for (int j = 0; j < 1000; ++j) {
            EXPECT_EQ(page[j].timestamp, 1600000000 + off + j);
            EXPECT_EQ(page[j].fileName, "file_" + std::to_string(off + j) + ".bin");
            EXPECT_EQ(page[j].eventType, ((off + j) % 2 == 0) ? "create" : "delete");
            EXPECT_EQ(page[j].mftRef, static_cast<uint64_t>(off + j + 1));
        }
    }

    // Empty batch is a successful no-op, matching insertFilesBatch.
    EXPECT_TRUE(store_.appendTimelineEventsBatch(scanId, {}));
}

// CA-030: path_asc / path_desc whitelist keys — case-insensitive full-path
// ordering; unknown keys keep falling back to the id default (injection-safe).
TEST_F(MetadataStoreTest, OrderByPathWhitelist) {
    int64_t scanId = store_.createScan(0, "quick", 100);
    ASSERT_GT(scanId, 0);

    const char* paths[] = {"/docs/b.pdf", "/Alpha/a.txt", "/alpha/z.txt", "/docs/a.pdf"};
    for (int i = 0; i < 4; ++i) {
        FileRecord r;
        r.name = "f" + std::to_string(i);
        r.path = paths[i];
        r.sizeBytes = 10;
        r.status = 0;
        ASSERT_GT(store_.insertFile(scanId, r), 0);
    }

    FileListFilter f;
    f.orderBy = "path_asc";
    auto asc = store_.getFiles(scanId, 0, 10, f);
    ASSERT_EQ(asc.size(), 4u);
    // NOCASE: /Alpha/a.txt and /alpha/* interleave by folded bytes.
    EXPECT_EQ(asc[0].path, "/Alpha/a.txt");
    EXPECT_EQ(asc[1].path, "/alpha/z.txt");
    EXPECT_EQ(asc[2].path, "/docs/a.pdf");
    EXPECT_EQ(asc[3].path, "/docs/b.pdf");

    f.orderBy = "path_desc";
    auto desc = store_.getFiles(scanId, 0, 10, f);
    ASSERT_EQ(desc.size(), 4u);
    EXPECT_EQ(desc[0].path, "/docs/b.pdf");
    EXPECT_EQ(desc[1].path, "/docs/a.pdf");
    EXPECT_EQ(desc[2].path, "/alpha/z.txt");
    EXPECT_EQ(desc[3].path, "/Alpha/a.txt");

    // Non-whitelisted key: id fallback (stable), table untouched.
    f.orderBy = "path; DROP TABLE files";
    auto safe = store_.getFiles(scanId, 0, 10, f);
    ASSERT_EQ(safe.size(), 4u);
    for (size_t i = 1; i < safe.size(); ++i) {
        EXPECT_LE(safe[i - 1].id, safe[i].id);
    }
}

// CA-031: snippet fields are transient search output — insert paths must not
// persist them and read paths must not resurrect them.
TEST_F(MetadataStoreTest, SnippetIsTransientNeverPersisted) {
    int64_t scanId = store_.createScan(0, "quick", 100);
    ASSERT_GT(scanId, 0);

    FileRecord r;
    r.name = "leak.txt";
    r.path = "/docs/leak.txt";
    r.sizeBytes = 10;
    r.status = 0;
    r.snippet = "should never be stored";
    r.snippetMatchStart = 3;
    r.snippetMatchEnd = 9;
    int64_t fileId = store_.insertFile(scanId, r);
    ASSERT_GT(fileId, 0);

    auto page = store_.getFiles(scanId, 0, 10);
    ASSERT_EQ(page.size(), 1u);
    EXPECT_TRUE(page[0].snippet.empty());
    EXPECT_EQ(page[0].snippetMatchStart, -1);
    EXPECT_EQ(page[0].snippetMatchEnd, -1);

    auto byId = store_.getFileById(fileId);
    EXPECT_TRUE(byId.snippet.empty());
    EXPECT_EQ(byId.snippetMatchStart, -1);
    EXPECT_EQ(byId.snippetMatchEnd, -1);
}

// FAZ 1.2 keyset pagination: a cursor-driven page must be byte-identical to
// the same OFFSET page for every whitelist sort key in both directions —
// including 100-rows-per-value duplicate boundaries where the id tiebreaker
// decides the page edge (no skips, no duplicates).
TEST_F(MetadataStoreTest, KeysetCursorPagesMatchOffsetPages) {
    int64_t scanId = store_.createScan(0, "quick", 100);
    ASSERT_GT(scanId, 0);

    constexpr int kRows = 10000;
    constexpr int kPage = 500;
    {
        std::vector<FileRecord> batch;
        batch.reserve(1000);
        for (int i = 0; i < kRows; ++i) {
            FileRecord r;
            // Case-flipped prefixes interleave under COLLATE NOCASE.
            r.name = (i % 2 ? "File_" : "file_") + std::to_string(100000 + i) + ".bin";
            r.path = (i % 2 ? "/Docs" : "/docs") + std::to_string(i % 50) + "/f" + std::to_string(i) + ".bin";
            r.sizeBytes = static_cast<uint64_t>((i % 37) * 1024);
            r.confidence = i % 100;                    // 100 rows share each value
            r.createdAt = 1600000000 + (i % 500);
            r.modifiedAt = r.createdAt + (i % 3) - 1;  // CASE flips both ways
            r.status = 0;
            batch.push_back(r);
            if (static_cast<int>(batch.size()) == 1000) {
                ASSERT_TRUE(store_.insertFilesBatch(scanId, batch));
                batch.clear();
            }
        }
        ASSERT_TRUE(store_.insertFilesBatch(scanId, batch));
    }
    ASSERT_EQ(store_.getFileCount(scanId), kRows);

    // Renderer-side cursorValueFor parity: the native date CASE.
    auto dateKey = [](const FileRecord& r) {
        return r.modifiedAt > r.createdAt ? r.modifiedAt : r.createdAt;
    };

    const char* keys[] = {"confidence_asc", "confidence_desc", "size_asc", "size_desc",
                          "name_asc", "name_desc", "path_asc", "path_desc",
                          "date_asc", "date_desc"};
    for (const char* key : keys) {
        const std::string k(key);
        const bool textKey = k.rfind("name", 0) == 0 || k.rfind("path", 0) == 0;
        FileListFilter f;
        f.orderBy = k;
        int64_t lastV = 0;
        std::string lastText;
        int64_t lastId = 0;
        for (int off = 0; off < kRows; off += kPage) {
            auto ref = store_.getFiles(scanId, off, kPage, f);
            ASSERT_EQ(ref.size(), static_cast<size_t>(kPage)) << k << " offset " << off;
            FileListFilter cf = f;
            if (off > 0) {
                cf.hasCursor = true;
                cf.cursorId = lastId;
                cf.cursorV = lastV;
                cf.cursorText = lastText;
            }
            // Offset still travels but must be IGNORED while the cursor applies.
            auto page = store_.getFiles(scanId, off, kPage, cf);
            ASSERT_EQ(page.size(), ref.size()) << k << " cursor page " << off / kPage;
            for (size_t j = 0; j < ref.size(); ++j) {
                ASSERT_EQ(page[j].id, ref[j].id)
                    << k << " page " << off / kPage << " row " << j;
            }
            const FileRecord& last = ref.back();
            lastId = last.id;
            if (textKey) {
                lastText = k.rfind("name", 0) == 0 ? last.name : last.path;
                lastV = 0;
            } else if (k.rfind("date", 0) == 0) {
                lastV = dateKey(last);
            } else if (k.rfind("confidence", 0) == 0) {
                lastV = last.confidence;
            } else {
                lastV = static_cast<int64_t>(last.sizeBytes);
            }
        }
    }
}

// Keyset boundary with a single shared sort value: every row has the same
// confidence, so every page edge is decided by the id tiebreaker alone.
TEST_F(MetadataStoreTest, KeysetCursorTiebreakerSameValue) {
    int64_t scanId = store_.createScan(0, "quick", 100);
    ASSERT_GT(scanId, 0);

    std::vector<FileRecord> batch(10);
    for (int i = 0; i < 10; ++i) {
        batch[static_cast<size_t>(i)].name = "same_" + std::to_string(i) + ".bin";
        batch[static_cast<size_t>(i)].confidence = 50;
        batch[static_cast<size_t>(i)].status = 0;
    }
    ASSERT_TRUE(store_.insertFilesBatch(scanId, batch));

    FileListFilter f;
    f.orderBy = "confidence_desc";
    std::vector<int64_t> seen;
    int64_t lastId = 0;
    bool haveCursor = false;
    for (int guard = 0; guard < 10; ++guard) {
        FileListFilter cf = f;
        cf.hasCursor = haveCursor;
        cf.cursorId = lastId;
        cf.cursorV = 50;
        auto page = store_.getFiles(scanId, 0, 3, cf);
        if (page.empty()) break;
        // Full pages except the last one (10 rows / 3 per page → 3,3,3,1).
        ASSERT_EQ(page.size(), std::min<size_t>(3, 10 - seen.size()));
        for (const auto& r : page) seen.push_back(r.id);
        lastId = page.back().id;
        haveCursor = true;
    }
    ASSERT_EQ(seen.size(), 10u);
    for (size_t i = 1; i < seen.size(); ++i) {
        EXPECT_LT(seen[i - 1], seen[i]) << "duplicate or skipped id at " << i;
    }
}

// Unknown / default sort keys are not keyset-capable: the cursor must be
// ignored and the OFFSET path used verbatim.
TEST_F(MetadataStoreTest, KeysetCursorUnknownKeyFallsBackToOffset) {
    int64_t scanId = store_.createScan(0, "quick", 100);
    ASSERT_GT(scanId, 0);

    std::vector<FileRecord> batch(7);
    for (int i = 0; i < 7; ++i) {
        batch[static_cast<size_t>(i)].name = "f" + std::to_string(i) + ".bin";
        batch[static_cast<size_t>(i)].confidence = i;
        batch[static_cast<size_t>(i)].status = 0;
    }
    ASSERT_TRUE(store_.insertFilesBatch(scanId, batch));

    const char* keys[] = {"", "id", "bogus_desc", "confidence; DROP TABLE files"};
    for (const char* key : keys) {
        FileListFilter cf;
        cf.orderBy = key;
        cf.hasCursor = true;
        cf.cursorId = 3;
        cf.cursorV = 999999;
        auto page = store_.getFiles(scanId, 2, 2, cf);
        FileListFilter ref;
        ref.orderBy = key;
        auto expected = store_.getFiles(scanId, 2, 2, ref);
        ASSERT_EQ(page.size(), expected.size()) << "key=" << key;
        for (size_t j = 0; j < expected.size(); ++j) {
            EXPECT_EQ(page[j].id, expected[j].id) << "key=" << key;
        }
    }
}

// ---- FAZ 1.3c: streaming CSV export ----

namespace {
std::string readFileBytes(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return std::string((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

// Non-ASCII content MUST be written as hex-escape byte literals: MSVC without
// /utf-8 runs a codepage conversion on non-ASCII source literals (u8 included)
// and double-encodes them. Hex escapes are byte-exact on every toolchain, so
// the assertions below prove real UTF-8 passthrough (renderer parity) instead
// of compiler-codepage accidents. '—' = E2 80 94, 'şğüöçı' = the escapes below.
const std::string kEmDash = "\xE2\x80\x94";
const std::string kTurkish = "\xC5\x9F\xC4\x9F\xC3\xBC\xC3\xB6\xC3\xA7\xC4\xB1"; // şğüöçı

// Renderer-parity header labels (csv.* keys, tr locale).
std::vector<std::string> csvHeader() {
    return {"Ad", "Boyut (bayt)", "Kategori", "G\xC3\xBCven", "Durum", "Yol", "Kaynak",
            "Ba\xC5\x9Flang\xC4\xB1\xC3\xA7 Sekt\xC3\xB6r\xC3\xBC", "Olu\xC5\x9Fturma", "De\xC4\x9Fi\xC5\x9Ftirme"};
}
} // namespace

TEST_F(MetadataStoreTest, ExportCsvHeaderQuotingAndDates) {
    const int64_t scanId = store_.createScan(0, "deep", 100);
    ASSERT_GT(scanId, 0);

    auto mk = [&](const std::string& name, const std::string& source, int status,
                  int64_t createdAt, int64_t modifiedAt) {
        FileRecord r;
        r.name = name;
        r.path = "/docs/" + name;
        r.sizeBytes = 123;
        r.status = status;
        r.confidence = 90;
        r.category = "Document";
        r.source = source;
        r.startSector = 10;
        r.createdAt = createdAt;
        r.modifiedAt = modifiedAt;
        return r;
    };
    ASSERT_TRUE(store_.insertFilesBatch(scanId, {
        mk("duz.txt", "mft", 0, 1700000000, 1700000001),
        mk("virgul,icinde.txt", "mft", 0, 0, 0),
        mk("tirnak\"icinde.txt", "mft", 0, 0, 0),
        mk("satir\nsonu.txt", "mft", 0, 0, 0),
        mk(kTurkish + ".txt", "mft", 0, 0, 0),
        mk("-bayragu.txt", "mft", 0, 0, 0),
        mk("carve_no_date.jpg", "carver", 0, 0, 0),
        mk("ayrilmis.txt", "mft", 1, 0, 0),
    }));

    const std::string dest =
        (std::filesystem::temp_directory_path() /
         ("byteback_csv_test_" + std::to_string(testPid()) + ".csv")).string();
    FileListFilter filter; // defaults: all statuses, no discovery rows exist anyway
    int64_t rows = -1;
    std::string err = "unchanged";
    ASSERT_TRUE(store_.exportCsv(scanId, dest, filter, csvHeader(),
                                 "FS tarihi yok", kEmDash, &rows, &err));
    EXPECT_TRUE(err.empty());
    ASSERT_EQ(rows, 8);

    const std::string bom = "\xEF\xBB\xBF";
    const std::string header =
        "Ad;Boyut (bayt);Kategori;G\xC3\xBCven;Durum;Yol;Kaynak;Ba\xC5\x9Flang\xC4\xB1\xC3\xA7 Sekt\xC3\xB6r\xC3\xBC;Olu\xC5\x9Fturma;De\xC4\x9Fi\xC5\x9Ftirme";
    const std::string expected =
        bom + header + "\r\n"
        // 1700000000 -> 2023-11-14T22:13:20.000Z (toISOString parity).
        "duz.txt;123;Document;90;0;/docs/duz.txt;mft;10;2023-11-14T22:13:20.000Z;2023-11-14T22:13:21.000Z\r\n"
        // csvCell parity: comma/quote/newline trigger RFC4180 quoting ("" escape)
        // on EVERY cell — the path inherits the name's special characters.
        "\"virgul,icinde.txt\";123;Document;90;0;\"/docs/virgul,icinde.txt\";mft;10;" + kEmDash + ";" + kEmDash + "\r\n"
        "\"tirnak\"\"icinde.txt\";123;Document;90;0;\"/docs/tirnak\"\"icinde.txt\";mft;10;" + kEmDash + ";" + kEmDash + "\r\n"
        "\"satir\nsonu.txt\";123;Document;90;0;\"/docs/satir\nsonu.txt\";mft;10;" + kEmDash + ";" + kEmDash + "\r\n"
        // UTF-8 Turkish passes through unquoted (byte-identical with the input).
        + kTurkish + ".txt;123;Document;90;0;/docs/" + kTurkish + ".txt;mft;10;" + kEmDash + ";" + kEmDash + "\r\n"
        // Formula-injection guard: leading '-' gains a ' prefix on the cell it
        // starts with only — the path starts with '/', so it stays untouched.
        "'-bayragu.txt;123;Document;90;0;/docs/-bayragu.txt;mft;10;" + kEmDash + ";" + kEmDash + "\r\n"
        // Carve record with no FS date: localized no-FS-date label.
        "carve_no_date.jpg;123;Document;90;0;/docs/carve_no_date.jpg;carver;10;FS tarihi yok;FS tarihi yok\r\n"
        "ayrilmis.txt;123;Document;90;1;/docs/ayrilmis.txt;mft;10;" + kEmDash + ";" + kEmDash + "\r\n";
    EXPECT_EQ(readFileBytes(dest), expected);
    std::filesystem::remove(dest);
}

TEST_F(MetadataStoreTest, ExportCsvRespectsFilterAndOrderBy) {
    const int64_t scanId = store_.createScan(0, "deep", 100);
    ASSERT_GT(scanId, 0);

    auto mk = [&](const std::string& name, int status, uint64_t size) {
        FileRecord r;
        r.name = name;
        r.sizeBytes = size;
        r.status = status;
        r.source = "mft";
        return r;
    };
    ASSERT_TRUE(store_.insertFilesBatch(scanId, {
        mk("kucuk.txt", 0, 10),
        mk("buyuk.txt", 0, 900),
        mk("orta.txt", 1, 300),
    }));

    const std::string dest =
        (std::filesystem::temp_directory_path() /
         ("byteback_csv_filter_" + std::to_string(testPid()) + ".csv")).string();

    // Status filter: deleted only.
    FileListFilter del;
    del.status = 0;
    int64_t rows = -1;
    std::string err;
    ASSERT_TRUE(store_.exportCsv(scanId, dest, del, csvHeader(), "x", "—", &rows, &err));
    EXPECT_EQ(rows, 2);
    const std::string delFile = readFileBytes(dest);
    EXPECT_NE(delFile.find("kucuk.txt"), std::string::npos);
    EXPECT_NE(delFile.find("buyuk.txt"), std::string::npos);
    EXPECT_EQ(delFile.find("orta.txt"), std::string::npos);

    // Size bounds + orderBy parity with getFiles (size_desc): the single row
    // must be buyuk.txt AND it must be the first data row.
    FileListFilter sized;
    sized.status = 0;
    sized.sizeMin = 100;
    sized.orderBy = "size_desc";
    rows = -1;
    ASSERT_TRUE(store_.exportCsv(scanId, dest, sized, csvHeader(), "x", "—", &rows, &err));
    EXPECT_EQ(rows, 1);
    const std::string sizedFile = readFileBytes(dest);
    const size_t headerEnd = sizedFile.find("\r\n");
    ASSERT_NE(headerEnd, std::string::npos);
    EXPECT_EQ(sizedFile.find("buyuk.txt"), headerEnd + 2);
    EXPECT_EQ(sizedFile.find("kucuk.txt"), std::string::npos);

    // Name query rides the same FTS/LIKE dispatch as getFiles/searchFiles.
    FileListFilter q;
    q.query = "kucuk";
    rows = -1;
    err.clear();
    ASSERT_TRUE(store_.exportCsv(scanId, dest, q, csvHeader(), "x", "—", &rows, &err)) << err;
    EXPECT_EQ(rows, 1);
    EXPECT_NE(readFileBytes(dest).find("kucuk.txt"), std::string::npos);
    std::filesystem::remove(dest);
}

TEST_F(MetadataStoreTest, ExportCsvLargeRowSetFlushesEvery1000) {
    const int64_t scanId = store_.createScan(0, "deep", 100000);
    ASSERT_GT(scanId, 0);

    std::vector<FileRecord> batch(2500);
    for (size_t i = 0; i < batch.size(); ++i) {
        batch[i].name = "r" + std::to_string(i) + ".bin";
        batch[i].sizeBytes = static_cast<uint64_t>(i);
        batch[i].status = 0;
    }
    ASSERT_TRUE(store_.insertFilesBatch(scanId, batch));

    const std::string dest =
        (std::filesystem::temp_directory_path() /
         ("byteback_csv_bulk_" + std::to_string(testPid()) + ".csv")).string();
    int64_t rows = -1;
    std::string err;
    ASSERT_TRUE(store_.exportCsv(scanId, dest, {}, csvHeader(), "x", "—", &rows, &err));
    EXPECT_EQ(rows, 2500);

    // Header line + 2500 CRLF-terminated rows.
    const std::string file = readFileBytes(dest);
    const int64_t newlines = static_cast<int64_t>(std::count(file.begin(), file.end(), '\n'));
    EXPECT_EQ(newlines, 2501);
    EXPECT_EQ(file.compare(0, 3, "\xEF\xBB\xBF"), 0);
    std::filesystem::remove(dest);
}

TEST_F(MetadataStoreTest, ExportCsv100kCompletesUnder10s) {
    const int64_t scanId = store_.createScan(0, "deep", 100000);
    ASSERT_GT(scanId, 0);
    constexpr int kN = 100000;
    std::vector<FileRecord> batch;
    batch.reserve(1000);
    for (int i = 0; i < kN; ++i) {
        FileRecord r;
        r.name = "r" + std::to_string(i) + ".bin";
        r.path = "/p/" + r.name;
        r.sizeBytes = static_cast<uint64_t>(i);
        r.status = 0;
        r.confidence = 80;
        batch.push_back(std::move(r));
        if (batch.size() == 1000) {
            ASSERT_TRUE(store_.insertFilesBatch(scanId, batch));
            batch.clear();
        }
    }
    if (!batch.empty()) ASSERT_TRUE(store_.insertFilesBatch(scanId, batch));

    const std::string dest =
        (std::filesystem::temp_directory_path() /
         ("byteback_csv_100k_" + std::to_string(testPid()) + ".csv")).string();
    int64_t rows = -1;
    std::string err;
    const auto t0 = std::chrono::steady_clock::now();
    ASSERT_TRUE(store_.exportCsv(scanId, dest, {}, csvHeader(), "x", "—", &rows, &err)) << err;
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - t0)
                        .count();
    EXPECT_EQ(rows, kN);
    EXPECT_LT(ms, 10000) << "exportCsv 100K took " << ms << " ms (gate <10s)";
    std::filesystem::remove(dest);
}

TEST_F(MetadataStoreTest, ExportCsvRejectsBadHeaderAndReportsError) {
    const int64_t scanId = store_.createScan(0, "quick", 10);
    ASSERT_GT(scanId, 0);
    const std::string dest =
        (std::filesystem::temp_directory_path() /
         ("byteback_csv_bad_" + std::to_string(testPid()) + ".csv")).string();

    int64_t rows = 7;
    std::string err;
    EXPECT_FALSE(store_.exportCsv(scanId, dest, {}, {"tek"}, "x", "—", &rows, &err));
    EXPECT_EQ(rows, 0);
    EXPECT_FALSE(err.empty());
    // No partial output may survive a rejected export.
    EXPECT_FALSE(std::filesystem::exists(dest));
    // Unwritable destination (a directory path) must fail with an error, not crash.
    const std::string dirDest = (std::filesystem::temp_directory_path() /
                                 ("byteback_csv_dir_" + std::to_string(testPid()))).string();
    std::filesystem::create_directories(dirDest);
    err.clear();
    EXPECT_FALSE(store_.exportCsv(scanId, dirDest, {}, csvHeader(), "x", "—", &rows, &err));
    EXPECT_FALSE(err.empty());
    std::filesystem::remove_all(dirDest);
}

// The save dialog hands over a UTF-8 path; Turkish profile folders ("Masaüstü")
// are the normal case, not an edge case.
TEST_F(MetadataStoreTest, ExportCsvWritesToNonAsciiUtf8Path) {
    const int64_t scanId = store_.createScan(0, "quick", 10);
    ASSERT_GT(scanId, 0);
    FileRecord r;
    r.name = "a.txt";
    r.path = "/a.txt";
    r.sizeBytes = 1;
    r.source = "mft";
    ASSERT_TRUE(store_.insertFilesBatch(scanId, {r}));

    const auto dir = std::filesystem::temp_directory_path() /
                     std::filesystem::u8path("byteback_csv_ş_" + std::to_string(testPid()));
    std::filesystem::create_directories(dir);
    const auto file = dir / std::filesystem::u8path("sonuç.csv");

    int64_t rows = 0;
    std::string err;
    EXPECT_TRUE(store_.exportCsv(scanId, file.u8string(), {}, csvHeader(), "x", "-", &rows, &err)) << err;
    EXPECT_EQ(rows, 1);
    EXPECT_TRUE(std::filesystem::exists(file));
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(SeedFileRecord, ParseMftRefAcceptsNonNegativeInteger) {
    EXPECT_EQ(parseSeedMftRef(true, 5.0), 5);
    EXPECT_EQ(parseSeedMftRef(true, 0.0), 0);
    EXPECT_EQ(parseSeedMftRef(false, 5.0), -1);
    EXPECT_EQ(parseSeedMftRef(true, -1.0), -1);
}

TEST(SeedFileRecord, AppendSeedRunRejectsNonPositive) {
    FileRecord r;
    appendSeedRun(r, 1.0, 1.0);
    ASSERT_EQ(r.runs.size(), 1u);
    EXPECT_EQ(r.runs[0].startSector, 1u);
    EXPECT_EQ(r.runs[0].sectorCount, 1u);
    appendSeedRun(r, 1.0, 0.0);
    appendSeedRun(r, -1.0, 1.0);
    EXPECT_EQ(r.runs.size(), 1u);
}

TEST(SeedFileRecord, ImagePathRejectsDevices) {
    EXPECT_TRUE(isSeedEvidenceImagePath("C:\\cases\\disk.img"));
    EXPECT_FALSE(isSeedEvidenceImagePath("\\\\.\\PhysicalDrive0"));
    EXPECT_FALSE(isSeedEvidenceImagePath("\\\\.\\C:"));
    EXPECT_FALSE(isSeedEvidenceImagePath("http://host/disk.img"));
    EXPECT_FALSE(isSeedEvidenceImagePath("HTTPS://host/disk.E01"));
    EXPECT_FALSE(isSeedEvidenceImagePath("/dev/sda"));
    EXPECT_FALSE(isSeedEvidenceImagePath(""));
}

TEST_F(MetadataStoreTest, OverlappedDeletedConfidenceRescaled) {
    int64_t scanId = store_.createScan(0, "quick", 1000);

    FileRecord live;
    live.name = "live.bin";
    live.source = "ntfs_mft";
    live.status = 1;                    // allocated
    live.confidence = 95;
    live.runs = {{100, 10}};            // sectors 100-109
    ASSERT_GT(store_.insertFile(scanId, live), 0);

    FileRecord dead;
    dead.name = "dead.bin";
    dead.source = "ntfs_mft";
    dead.status = 0;                    // deleted
    dead.confidence = 80;
    dead.runs = {{105, 10}};            // half its span (105-109) overlaps live
    ASSERT_GT(store_.insertFile(scanId, dead), 0);

    FileRecord free_;
    free_.name = "free.bin";
    free_.source = "ntfs_mft";
    free_.status = 0;
    free_.confidence = 80;
    free_.runs = {{500, 10}};           // no overlap — untouched
    ASSERT_GT(store_.insertFile(scanId, free_), 0);

    ASSERT_TRUE(store_.completeScan(scanId, 1));

    auto page = store_.getFiles(scanId, 0, 10);
    ASSERT_EQ(page.size(), 3u);
    for (const auto& f : page) {
        if (f.name == "dead.bin") {
            // 50% overlap → cap at round(0.5*95)=48; existing 80 > 48 → 48.
            EXPECT_EQ(f.confidence, 48);
        } else if (f.name == "free.bin") {
            EXPECT_EQ(f.confidence, 80) << "unoverlapped record must keep confidence";
        } else {
            EXPECT_EQ(f.confidence, 95);
        }
    }
}

TEST_F(MetadataStoreTest, ExternalContentFtsInsertMatchUpdateDeleteAndSortIndexes) {
    const int64_t scanId = store_.createScan(0, "deep", 1000);
    ASSERT_GT(scanId, 0);

    FileRecord a;
    a.name = "original_invoice.pdf";
    a.path = "/finance/original_invoice.pdf";
    a.extension = "pdf";
    a.source = "ntfs_mft";
    a.status = 0;
    const int64_t idA = store_.insertFile(scanId, a);
    ASSERT_GT(idA, 0);

    FileRecord b;
    b.name = "keep_me.txt";
    b.path = "/docs/keep_me.txt";
    b.extension = "txt";
    b.source = "ntfs_mft";
    b.status = 1;
    const int64_t idB = store_.insertFile(scanId, b);
    ASSERT_GT(idB, 0);

    ASSERT_EQ(store_.searchFiles(scanId, "original_invoice", 0, 10, false).size(), 1u);
    store_.close();

    // Verify external-content FTS5 definition, new sort indexes, and direct
    // SQL UPDATE (name + content_hash) and DELETE without "SQL logic error".
    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open(path_.c_str(), &db), SQLITE_OK);

    {
        sqlite3_stmt* st = nullptr;
        ASSERT_EQ(sqlite3_prepare_v2(
            db, "SELECT sql FROM sqlite_master WHERE type='table' AND name='files_fts';",
            -1, &st, nullptr), SQLITE_OK);
        ASSERT_EQ(sqlite3_step(st), SQLITE_ROW);
        const char* rawSql = reinterpret_cast<const char*>(sqlite3_column_text(st, 0));
        ASSERT_NE(rawSql, nullptr);
        const std::string ftsSql(rawSql);
        EXPECT_NE(ftsSql.find("content='files'"), std::string::npos) << ftsSql;
        EXPECT_NE(ftsSql.find("content_rowid='id'"), std::string::npos) << ftsSql;
        sqlite3_finalize(st);
    }

    for (const char* idxName : {"idx_files_scan_name", "idx_files_scan_path", "idx_files_scan_date"}) {
        sqlite3_stmt* st = nullptr;
        ASSERT_EQ(sqlite3_prepare_v2(
            db, "SELECT 1 FROM sqlite_master WHERE type='index' AND name=?;",
            -1, &st, nullptr), SQLITE_OK);
        sqlite3_bind_text(st, 1, idxName, -1, SQLITE_STATIC);
        EXPECT_EQ(sqlite3_step(st), SQLITE_ROW) << "missing index: " << idxName;
        sqlite3_finalize(st);
    }

    char* err = nullptr;
    // Update non-FTS column (content_hash).
    const std::string updHash =
        "UPDATE files SET content_hash='0123456789abcdef0123456789abcdef' WHERE id=" + std::to_string(idA) + ";";
    ASSERT_EQ(sqlite3_exec(db, updHash.c_str(), nullptr, nullptr, &err), SQLITE_OK)
        << (err ? err : "unknown");
    if (err) { sqlite3_free(err); err = nullptr; }

    // Update FTS-indexed columns (name + path).
    const std::string updName =
        "UPDATE files SET name='renamed_receipt.pdf', path='/finance/renamed_receipt.pdf' WHERE id=" +
        std::to_string(idA) + ";";
    ASSERT_EQ(sqlite3_exec(db, updName.c_str(), nullptr, nullptr, &err), SQLITE_OK)
        << (err ? err : "unknown");
    if (err) { sqlite3_free(err); err = nullptr; }

    // Delete row B directly (fires external-content 'delete' trigger).
    const std::string delB = "DELETE FROM files WHERE id=" + std::to_string(idB) + ";";
    ASSERT_EQ(sqlite3_exec(db, delB.c_str(), nullptr, nullptr, &err), SQLITE_OK)
        << (err ? err : "unknown");
    if (err) { sqlite3_free(err); err = nullptr; }
    sqlite3_close(db);

    ASSERT_TRUE(store_.open(path_));
    EXPECT_TRUE(store_.searchFiles(scanId, "original_invoice", 0, 10, false).empty());
    EXPECT_TRUE(store_.searchFiles(scanId, "keep_me", 0, 10, false).empty());
    const auto hits = store_.searchFiles(scanId, "renamed_receipt", 0, 10, false);
    ASSERT_EQ(hits.size(), 1u);
    EXPECT_EQ(hits[0].id, idA);
    EXPECT_EQ(hits[0].contentHash, "0123456789abcdef0123456789abcdef");

    EXPECT_TRUE(store_.clearScanRecords(scanId));
    EXPECT_EQ(store_.getFileCount(scanId), 0);
    EXPECT_TRUE(store_.searchFiles(scanId, "renamed_receipt", 0, 10, false).empty());
}

TEST_F(MetadataStoreTest, LegacyStandaloneFtsSurvivesReopenUpdateAndDelete) {
    const int64_t scanId = store_.createScan(0, "deep", 100);
    ASSERT_GT(scanId, 0);
    store_.close();

    // Replace files_fts with a legacy standalone FTS5 table (no content='files').
    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open(path_.c_str(), &db), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(db,
        "DROP TRIGGER IF EXISTS files_fts_ai;"
        "DROP TRIGGER IF EXISTS files_fts_ad;"
        "DROP TRIGGER IF EXISTS files_fts_au;"
        "DROP TABLE IF EXISTS files_fts;"
        "CREATE VIRTUAL TABLE files_fts USING fts5(scan_id UNINDEXED, name, path, extension);",
        nullptr, nullptr, nullptr), SQLITE_OK);
    sqlite3_close(db);

    ASSERT_TRUE(store_.open(path_));
    FileRecord r;
    r.name = "legacy_doc.txt";
    r.path = "/legacy/legacy_doc.txt";
    r.extension = "txt";
    r.source = "ntfs_mft";
    const int64_t id = store_.insertFile(scanId, r);
    ASSERT_GT(id, 0);
    EXPECT_EQ(store_.searchFiles(scanId, "legacy_doc", 0, 10, false).size(), 1u);
    EXPECT_TRUE(store_.trySetContentHash(id, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"));
    store_.close();

    ASSERT_EQ(sqlite3_open(path_.c_str(), &db), SQLITE_OK);
    char* err = nullptr;
    const std::string upd = "UPDATE files SET name='legacy_renamed.txt' WHERE id=" + std::to_string(id) + ";";
    ASSERT_EQ(sqlite3_exec(db, upd.c_str(), nullptr, nullptr, &err), SQLITE_OK)
        << (err ? err : "unknown");
    if (err) { sqlite3_free(err); err = nullptr; }
    sqlite3_close(db);

    ASSERT_TRUE(store_.open(path_));
    EXPECT_EQ(store_.searchFiles(scanId, "legacy_renamed", 0, 10, false).size(), 1u);
    EXPECT_TRUE(store_.clearScanRecords(scanId));
    EXPECT_EQ(store_.getFileCount(scanId), 0);
}

TEST_F(MetadataStoreTest, StreamDedupHydrationKeysetOver5000Rows) {
    const int64_t scanA = store_.createScan(0, "deep", 500000);
    const int64_t scanB = store_.createScan(1, "deep", 500000);
    ASSERT_GT(scanA, 0);
    ASSERT_GT(scanB, 0);

    constexpr size_t kRows = 5500u; // crosses the 4096-row keyset page boundary
    std::vector<FileRecord> batch;
    batch.reserve(1000u);
    for (size_t i = 0; i < kRows; ++i) {
        FileRecord r;
        r.name = "item_" + std::to_string(i) + ".bin";
        r.path = "/vol/" + r.name;
        r.extension = "bin";
        r.startSector = 1000ull + static_cast<uint64_t>(i) * 16ull;
        r.endSector = r.startSector + 7ull;
        r.startByteOffset = (i % 4u) * 128ull;
        r.sizeBytes = 4096ull + static_cast<uint64_t>(i);
        r.confidence = static_cast<int>(50 + (i % 50u));
        r.source = (i % 5u == 0u) ? "carver" : "ntfs_mft";
        r.contentHash = (i % 5u == 0u) ? "d41d8cd98f00b204e9800998ecf8427e" : "";
        r.runs = {{r.startSector, 8ull}};
        r.residentData = {1, 2, 3, 4};
        batch.push_back(std::move(r));
        if (batch.size() == 1000u) {
            ASSERT_TRUE(store_.insertFilesBatch(scanA, batch));
            batch.clear();
        }
    }
    if (!batch.empty()) ASSERT_TRUE(store_.insertFilesBatch(scanA, batch));

    // Seed another scan's rows that must NOT leak into scanA's stream.
    FileRecord other;
    other.name = "other_scan.bin";
    other.source = "ntfs_mft";
    other.startSector = 999999;
    other.endSector = 999999;
    ASSERT_GT(store_.insertFile(scanB, other), 0);

    size_t streamed = 0;
    uint64_t prevStart = 0;
    const bool ok = store_.streamDedupHydration(scanA, [&](const DedupHydrationRow& row) {
        if (streamed == 0u || streamed == 4095u || streamed == 4096u || streamed == kRows - 1u) {
            EXPECT_EQ(row.startSector, 1000ull + static_cast<uint64_t>(streamed) * 16ull);
            EXPECT_EQ(row.endSector, row.startSector + 7ull);
            EXPECT_EQ(row.startByteOffset, (streamed % 4u) * 128ull);
            EXPECT_EQ(row.sizeBytes, 4096ull + static_cast<uint64_t>(streamed));
            EXPECT_EQ(row.confidence, static_cast<int>(50 + (streamed % 50u)));
            EXPECT_EQ(row.name, "item_" + std::to_string(streamed) + ".bin");
            EXPECT_EQ(row.path, "/vol/" + row.name);
            EXPECT_EQ(row.source, (streamed % 5u == 0u) ? "carver" : "ntfs_mft");
            EXPECT_EQ(row.contentHash, (streamed % 5u == 0u) ? "d41d8cd98f00b204e9800998ecf8427e" : "");
        }
        EXPECT_GT(row.startSector, prevStart);
        prevStart = row.startSector;
        ++streamed;
    });
    EXPECT_TRUE(ok);
    EXPECT_EQ(streamed, kRows);
}

TEST_F(MetadataStoreTest, ReplaceContentChunksAndHashEmptyContentTransactional) {
    const int64_t scanId = store_.createScan(0, "deep", 1000);
    ASSERT_GT(scanId, 0);

    // 1. replaceContentChunks + appendContentChunks over 250 chunks in one tx.
    FileRecord doc;
    doc.name = "big_log.txt";
    doc.path = "/logs/big_log.txt";
    doc.sizeBytes = 5;
    doc.source = "ntfs_mft";
    doc.residentData = {'a', 'l', 'p', 'h', 'a'};
    const int64_t fileId = store_.insertFile(scanId, doc);
    ASSERT_GT(fileId, 0);

    std::vector<std::string> chunks;
    chunks.reserve(200u);
    for (int i = 0; i < 200; ++i) {
        chunks.push_back("chunk_payload_" + std::to_string(i) + " needle_alpha");
    }
    ASSERT_TRUE(store_.replaceContentChunks(fileId, chunks));
    ASSERT_TRUE(store_.appendContentChunks(fileId, {"trailing_chunk needle_beta"}));

    EXPECT_EQ(store_.searchContentFts(scanId, "needle_alpha", 0, 10).size(), 1u);
    EXPECT_EQ(store_.searchContentFts(scanId, "needle_beta", 0, 10).size(), 1u);
    EXPECT_EQ(store_.getContentIndexCount(scanId), 1);

    // Replacing removes all prior chunks atomically and inserts only the new one.
    ASSERT_TRUE(store_.replaceContentChunks(fileId, {"replacement_only needle_gamma"}));
    EXPECT_TRUE(store_.searchContentFts(scanId, "needle_alpha", 0, 10).empty());
    EXPECT_TRUE(store_.searchContentFts(scanId, "needle_beta", 0, 10).empty());
    EXPECT_EQ(store_.searchContentFts(scanId, "needle_gamma", 0, 10).size(), 1u);

    // 2. hashEmptyContent batched across >512 rows (crosses kFlushBatch boundary).
    std::vector<FileRecord> resBatch;
    resBatch.reserve(600u);
    for (int i = 0; i < 600; ++i) {
        FileRecord r;
        r.name = "res_" + std::to_string(i) + ".txt";
        r.path = "/res/" + r.name;
        r.sizeBytes = 6;
        r.source = "ntfs_mft";
        r.residentData = {'h', 'e', 'l', 'l', 'o', static_cast<uint8_t>('0' + (i % 10))};
        resBatch.push_back(std::move(r));
    }
    ASSERT_TRUE(store_.insertFilesBatch(scanId, resBatch));
    EXPECT_EQ(store_.hashEmptyContent(scanId, nullptr), 601);
    EXPECT_EQ(store_.hashEmptyContent(scanId, nullptr), 0);
}
