// Contract tests for the plain-C facade (byteback_api.h) recovery gate.
// Fixture pattern mirrors test_api_scan.cpp: the FAT16 volume image is
// scanned through the facade, the TEST.TXT entry path is captured from the
// result callback exactly as a shell consumer would receive it, and that
// path is fed back into bb_recover_files.
#include "byteback_api.h"
#include "byteback_db.h"
#include "fixtures/volume_fixtures.h"
#include "recovery/path_util.h"
#include "test_temp_path.h"

// White-box access to the facade's destination guard: canonicalization and
// the evidence-disk comparison are exercised directly against the real
// temp volume — a physical-drive scan cannot be fixture-generated without
// admin rights and real hardware (same pattern as api_common.h coverage in
// test_api_scan.cpp).
#include "../src/api/api_common.h"
// White-box access to the generation boundary itself: the end-to-end reset
// test cannot distinguish watermark+lock enforcement from plain row
// deletion, so the mutation pin below pokes both mechanisms directly.
#include "../src/api/api_session.h"

#include <gtest/gtest.h>
#include <atomic>
#include <chrono>
#include <cctype>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>
#include <sys/stat.h>

namespace {

std::string writeImage(const std::vector<uint8_t>& bytes, const std::string& stem) {
    const auto path = bytebackTestTemp(stem, ".img");
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(bytes.data()),
              static_cast<std::streamsize>(bytes.size()));
    out.close();
    return path.string();
}

void removeDb(const std::string& dbPath) {
    std::filesystem::remove(dbPath);
    std::filesystem::remove(dbPath + "-wal");
    std::filesystem::remove(dbPath + "-shm");
    std::filesystem::remove(dbPath + ".audit.log");
}

struct ApiRecoveryTemp {
    std::string imagePath;
    std::string dbPath;
    std::string destDir;
    explicit ApiRecoveryTemp(const std::string& stem) {
        dbPath = bytebackTestTemp(stem, ".db").string();
        destDir = bytebackTestTemp(stem + "_dest").string();
        removeDb(dbPath);
        std::filesystem::remove_all(destDir);
    }
    ~ApiRecoveryTemp() {
        if (!imagePath.empty()) std::filesystem::remove(imagePath);
        removeDb(dbPath);
        std::filesystem::remove_all(destDir);
    }
};

// Scan-side capture: every result entry with "TEST" in its name is copied
// out (path verbatim, plus the stable file id the recovery ABI consumes).
struct ScanCapture {
    std::atomic<bool> completed{false};
    std::atomic<bool> sawTest{false};
    // Scan-thread-only writes; read after the scan thread is joined or the
    // completion ordering discussed in recoverOneFile applies.
    std::string testPath;
    uint64_t testSize = 0;
    uint64_t testId = 0; // stable scan-row id — the recovery identity
};

void captureProgress(const bb_scan_progress* p, void* user) {
    auto* s = static_cast<ScanCapture*>(user);
    if (!p) return;
    if (p->bytes_total > 0 && p->bytes_scanned >= p->bytes_total)
        s->completed.store(true, std::memory_order_release);
}

void captureResults(const bb_file_entry* batch, uint32_t count, void* user) {
    auto* s = static_cast<ScanCapture*>(user);
    if (!batch) return;
    for (uint32_t i = 0; i < count; ++i) {
        if (std::strstr(batch[i].name, "TEST") != nullptr) {
            s->testPath = batch[i].path;
            s->testSize = batch[i].size_bytes;
            s->testId = batch[i].file_id;
            s->sawTest.store(true, std::memory_order_release);
        }
    }
}

struct RecoverProbe {
    std::atomic<bool> alive{true};
    std::atomic<bool> callbackAfterDestroy{false};
    std::atomic<uint32_t> calls{0};
    std::atomic<uint32_t> lastDone{0};
    std::atomic<uint32_t> lastTotal{0};

    void note() {
        if (!alive.load(std::memory_order_acquire))
            callbackAfterDestroy.store(true, std::memory_order_release);
    }
};

struct ResultProbe {
    std::atomic<uint32_t> calls{0};
    std::atomic<int> lastStatus{-1};
    std::atomic<uint64_t> lastId{0};
};

void captureResult(const bb_recover_result* r, void* user) {
    auto* p = static_cast<ResultProbe*>(user);
    if (!r) return;
    p->calls.fetch_add(1, std::memory_order_relaxed);
    p->lastStatus.store(static_cast<int>(r->status), std::memory_order_relaxed);
    p->lastId.store(r->file_id, std::memory_order_relaxed);
}

void recoverProgress(uint32_t done, uint32_t total, void* user) {
    auto* p = static_cast<RecoverProbe*>(user);
    p->note();
    p->calls.fetch_add(1, std::memory_order_relaxed);
    p->lastDone.store(done, std::memory_order_relaxed);
    p->lastTotal.store(total, std::memory_order_relaxed);
}

bool waitFor(const std::atomic<bool>& flag, int timeoutMs) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    while (!flag.load(std::memory_order_acquire) && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    return flag.load(std::memory_order_acquire);
}

// Scan the fixture image to completion inside a live session. The session
// must stay alive — recovery runs through it.
bb_scan_session* scanFixtureToCompletion(ApiRecoveryTemp& tmp, ScanCapture& cap,
                                         const std::string& stem) {
    auto fatVol = byteback::testfix::buildFat16Volume();
    auto disk = byteback::testfix::buildMbrDiskWithFatPartition(fatVol, 2048);
    tmp.imagePath = writeImage(disk, stem);

    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 0;
    opts.db_path = tmp.dbPath.c_str();

    bb_scan_session* session = bb_scan_create(&opts);
    if (!session) return nullptr;
    if (bb_scan_start(session, captureProgress, captureResults, nullptr, &cap) != 0) {
        bb_scan_destroy(session);
        return nullptr;
    }
    if (!waitFor(cap.completed, 15000)) {
        bb_scan_destroy(session);
        return nullptr;
    }
    // The completion tick precedes scanFinished on the scan thread, and the
    // final result batch flushes inside scanFinished — so completion alone
    // does not imply TEST.TXT was delivered. sawTest is release-stored after
    // testPath/testSize are written, so acquiring it here also synchronizes
    // those plain-string reads.
    if (!waitFor(cap.sawTest, 15000)) {
        bb_scan_destroy(session);
        return nullptr;
    }
    return session;
}

// Resolution races the scan db flush: the completion progress tick fires on
// the scan thread BEFORE scanFinished flushes the final record batch into
// the scan database, so a freshly completed scan can still have rows in
// flight for a few scheduler slices. Resolution failure is a clean negative
// return, so retrying within a generous deadline converges deterministically
// — the flush is ordered immediately after the tick on the same thread.
int recoverWithRetry(bb_scan_session* session, const uint64_t* ids, uint32_t count,
                     const char* destDir, bb_recover_progress_cb cb, void* user,
                     int timeoutMs) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    int rc = -1;
    do {
        rc = bb_recover_files(session, ids, count, destDir, cb, nullptr, user);
        if (rc == 0) return 0;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    } while (std::chrono::steady_clock::now() < deadline);
    return rc;
}

} // namespace

TEST(ApiRecovery, RecoverOneFileWritesPayload) {
    // happy path — and the per-file result contract: BB_RECOVER_OK echoes
    // the requested id with a non-empty output path.
    ApiRecoveryTemp tmp("byteback_api_rec_basic");
    ScanCapture cap;
    bb_scan_session* session = scanFixtureToCompletion(tmp, cap, "byteback_api_rec_basic");
    ASSERT_NE(session, nullptr) << bb_last_error();
    ASSERT_TRUE(cap.sawTest.load()) << "TEST.TXT not surfaced through bb_result_cb";
    ASSERT_FALSE(cap.testPath.empty());
    std::filesystem::create_directories(tmp.destDir);

    RecoverProbe probe;
    const uint64_t ids[] = {cap.testId};
    ASSERT_EQ(recoverWithRetry(session, ids, 1, tmp.destDir.c_str(),
                               recoverProgress, &probe, 15000), 0)
        << bb_last_error();

    // Recovery is asynchronous: wait for the per-file progress tick.
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
    while (probe.lastDone.load(std::memory_order_relaxed) < 1 &&
           std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(5));

    bb_scan_destroy(session);

    EXPECT_GE(probe.calls.load(), 1u) << "progress callback never fired";
    EXPECT_EQ(probe.lastDone.load(), 1u);
    EXPECT_EQ(probe.lastTotal.load(), 1u);

    // The engine writes flat into dest_dir under the sanitized basename.
    const auto outPath = std::filesystem::path(tmp.destDir) / "TEST.TXT";
    ASSERT_TRUE(std::filesystem::exists(outPath)) << "recovered output file missing";
    EXPECT_EQ(std::filesystem::file_size(outPath), cap.testSize);
    EXPECT_EQ(cap.testSize, 11u) << "fixture drifted: TEST.TXT is 11 bytes";
    std::ifstream in(outPath, std::ios::binary);
    ASSERT_TRUE(in.good());
    std::string content((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(content, "Hello FAT16");

    probe.alive.store(false, std::memory_order_release);
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    EXPECT_FALSE(probe.callbackAfterDestroy.load())
        << "recovery callback fired after bb_scan_destroy returned";
}

TEST(ApiRecovery, CancelReportsRemainingFilesAndCompletesProgress) {
    ApiRecoveryTemp tmp("byteback_api_rec_stop");
    ScanCapture cap;
    struct Probe {
        bb_scan_session* session = nullptr;
        std::vector<bb_recover_status> statuses;
        std::atomic<bool> finished{false};
    } probe;
    const std::unique_ptr<bb_scan_session, decltype(&bb_scan_destroy)> session(
        scanFixtureToCompletion(tmp, cap, "byteback_api_rec_stop"), bb_scan_destroy);
    ASSERT_NE(session.get(), nullptr) << bb_last_error();
    probe.session = session.get();
    ASSERT_TRUE(cap.sawTest.load());
    std::filesystem::create_directories(tmp.destDir);
    const uint64_t ids[] = {cap.testId, cap.testId};
    ASSERT_EQ(bb_recover_files(session.get(), ids, 2, tmp.destDir.c_str(),
        [](uint32_t done, uint32_t total, void* user) {
            auto& p = *static_cast<Probe*>(user);
            if (done == total) p.finished.store(true, std::memory_order_release);
        },
        [](const bb_recover_result* result, void* user) {
            auto& p = *static_cast<Probe*>(user);
            p.statuses.push_back(result->status);
            if (p.statuses.size() == 1) bb_recover_cancel(p.session);
        }, &probe), 0) << bb_last_error();
    ASSERT_TRUE(waitFor(probe.finished, 15000));
    EXPECT_EQ(probe.statuses, (std::vector<bb_recover_status>{BB_RECOVER_OK, BB_RECOVER_ABORTED}));
    EXPECT_TRUE(std::filesystem::exists(std::filesystem::path(tmp.destDir) / "TEST.TXT"));
    EXPECT_FALSE(std::filesystem::exists(std::filesystem::path(tmp.destDir) / "TEST_1.TXT"));
}

TEST(ApiRecovery, NonExistentDestRejected) {
    ApiRecoveryTemp tmp("byteback_api_rec_bdest");
    ScanCapture cap;
    bb_scan_session* session = scanFixtureToCompletion(tmp, cap, "byteback_api_rec_bdest");
    ASSERT_NE(session, nullptr) << bb_last_error();
    ASSERT_TRUE(cap.sawTest.load());
    // destDir deliberately never created.
    const auto missing = (std::filesystem::path(tmp.destDir) / "no_such_dir").string();

    const uint64_t ids[] = {cap.testId};
    EXPECT_LT(bb_recover_files(session, ids, 1, missing.c_str(), nullptr, nullptr, nullptr), 0);
    const char* err = bb_last_error();
    ASSERT_NE(err, nullptr);
    EXPECT_STRNE(err, "");

    bb_scan_destroy(session);
}

TEST(ApiRecovery, UnknownPathRejected) {
    ApiRecoveryTemp tmp("byteback_api_rec_badpath");
    ScanCapture cap;
    bb_scan_session* session = scanFixtureToCompletion(tmp, cap, "byteback_api_rec_badpath");
    ASSERT_NE(session, nullptr) << bb_last_error();
    std::filesystem::create_directories(tmp.destDir);

    const uint64_t ids[] = {999999999}; // no scan row carries this id
    // Same retry loop as the happy path: a NOT-found verdict must be stable
    // across the whole window, so assert every attempt fails. One attempt
    // after the scan-completed wait is enough in practice — the db flush is
    // long done — but resolution of a truly-absent path cannot false-pass.
    EXPECT_LT(bb_recover_files(session, ids, 1, tmp.destDir.c_str(), nullptr, nullptr, nullptr), 0);
    EXPECT_STRNE(bb_last_error(), "");

    bb_scan_destroy(session);
}

TEST(ApiRecovery, RecoverBeforeStartRejected) {
    ApiRecoveryTemp tmp("byteback_api_rec_unstarted");
    bb_scan_options opts{};
    opts.source_id = "nonexistent-source.img";
    opts.deep = 0;
    opts.db_path = tmp.dbPath.c_str();
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    std::filesystem::create_directories(tmp.destDir);

    const uint64_t ids[] = {1};
    EXPECT_LT(bb_recover_files(session, ids, 1, tmp.destDir.c_str(), nullptr, nullptr, nullptr), 0);
    EXPECT_STRNE(bb_last_error(), "");

    bb_scan_destroy(session);
}

TEST(ApiRecovery, InvalidArgsRejected) {
    ApiRecoveryTemp tmp("byteback_api_rec_args");
    ScanCapture cap;
    bb_scan_session* session = scanFixtureToCompletion(tmp, cap, "byteback_api_rec_args");
    ASSERT_NE(session, nullptr) << bb_last_error();
    ASSERT_TRUE(cap.sawTest.load());
    std::filesystem::create_directories(tmp.destDir);

    const uint64_t ids[] = {cap.testId};

    EXPECT_LT(bb_recover_files(nullptr, ids, 1, tmp.destDir.c_str(), nullptr, nullptr, nullptr), 0);
    EXPECT_STRNE(bb_last_error(), "");

    EXPECT_LT(bb_recover_files(session, nullptr, 1, tmp.destDir.c_str(), nullptr, nullptr, nullptr), 0);
    EXPECT_STRNE(bb_last_error(), "");

    EXPECT_LT(bb_recover_files(session, ids, 0, tmp.destDir.c_str(), nullptr, nullptr, nullptr), 0);
    EXPECT_STRNE(bb_last_error(), "");

    EXPECT_LT(bb_recover_files(session, ids, 1, nullptr, nullptr, nullptr, nullptr), 0);
    EXPECT_STRNE(bb_last_error(), "");

    EXPECT_LT(bb_recover_files(session, ids, 1, "", nullptr, nullptr, nullptr), 0);
    EXPECT_STRNE(bb_last_error(), "");

    // Traversal destination must not pass the safety gate.
    const std::string evil = tmp.destDir + "/../escape";
    EXPECT_LT(bb_recover_files(session, ids, 1, evil.c_str(), nullptr, nullptr, nullptr), 0);
    EXPECT_STRNE(bb_last_error(), "");

    // id 0 is never a scan row — rowids start at 1 — so it cannot resolve.
    const uint64_t zeroIds[] = {0};
    EXPECT_LT(bb_recover_files(session, zeroIds, 1, tmp.destDir.c_str(), nullptr, nullptr, nullptr), 0);
    EXPECT_STRNE(bb_last_error(), "");

    bb_scan_destroy(session);
}

TEST(ApiRecovery, ConcurrentRecoveryRejected) {
    ApiRecoveryTemp tmp("byteback_api_rec_conc");
    ScanCapture cap;
    bb_scan_session* session = scanFixtureToCompletion(tmp, cap, "byteback_api_rec_conc");
    ASSERT_NE(session, nullptr) << bb_last_error();
    ASSERT_TRUE(cap.sawTest.load());
    std::filesystem::create_directories(tmp.destDir);

    // The latch freezes recovery A inside its first progress callback, so a
    // second recovery request is deterministically concurrent with it.
    struct Latch {
        std::atomic<bool> entered{false};
        std::atomic<bool> release{false};
    } latch;
    const auto latchCb = [](uint32_t done, uint32_t total, void* user) {
        (void)done; (void)total;
        auto* l = static_cast<Latch*>(user);
        l->entered.store(true, std::memory_order_release);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (!l->release.load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
    };

    const uint64_t ids[] = {cap.testId};
    ASSERT_EQ(recoverWithRetry(session, ids, 1, tmp.destDir.c_str(), latchCb, &latch, 15000), 0)
        << bb_last_error();
    ASSERT_TRUE(waitFor(latch.entered, 15000)) << "recovery worker never reached its callback";

    EXPECT_LT(bb_recover_files(session, ids, 1, tmp.destDir.c_str(), nullptr, nullptr, nullptr), 0);
    const char* err = bb_last_error();
    ASSERT_NE(err, nullptr);
    EXPECT_NE(std::string(err).find("already in progress"), std::string::npos) << err;

    latch.release.store(true, std::memory_order_release);
    bb_scan_destroy(session);
}

TEST(ApiRecovery, DestroyJoinsRecoveryWorker) {
    ApiRecoveryTemp tmp("byteback_api_rec_join");
    ScanCapture cap;
    bb_scan_session* session = scanFixtureToCompletion(tmp, cap, "byteback_api_rec_join");
    ASSERT_NE(session, nullptr) << bb_last_error();
    ASSERT_TRUE(cap.sawTest.load());
    std::filesystem::create_directories(tmp.destDir);

    // Latch inside the progress callback: the worker is provably in flight
    // when destroy starts. The releaser guarantees the latch opens even under
    // a broken implementation, so a regression deadlocks the test instead of
    // passing silently — destroy must join the worker before returning.
    struct JoinProbe {
        RecoverProbe probe;
        std::atomic<bool> entered{false};
        std::atomic<bool> release{false};
    } jp;
    const auto latchCb = [](uint32_t done, uint32_t total, void* user) {
        auto* x = static_cast<JoinProbe*>(user);
        recoverProgress(done, total, &x->probe);
        x->entered.store(true, std::memory_order_release);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (!x->release.load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
    };

    const uint64_t ids[] = {cap.testId};
    ASSERT_EQ(recoverWithRetry(session, ids, 1, tmp.destDir.c_str(), latchCb, &jp, 15000), 0)
        << bb_last_error();
    ASSERT_TRUE(waitFor(jp.entered, 15000)) << "recovery worker never entered its callback";

    std::thread releaser([&jp] {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        jp.release.store(true, std::memory_order_release);
    });
    bb_scan_destroy(session); // must block until the latched callback returns
    releaser.join();

    jp.probe.alive.store(false, std::memory_order_release);
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    EXPECT_FALSE(jp.probe.callbackAfterDestroy.load())
        << "recovery callback fired after bb_scan_destroy returned";
}

TEST(ApiRecovery, ResidentRecordRecoversByteExact) {
    // H1: NTFS resident payloads live in resident_blob, which getFiles omits
    // from list rows — the resolution path must reload the full row or the
    // recovered file is empty garbage. A scan-generated fixture cannot carry
    // a resident row without a full NTFS image, so the row enters the scan db
    // through a second MetadataStore connection exactly the way the scan
    // pipeline writes it (insertFile persists resident_blob; proven by
    // MetadataStoreTest.ResidentBlobRoundTrip).
    ApiRecoveryTemp tmp("byteback_api_rec_resident");
    ScanCapture cap;
    bb_scan_session* session = scanFixtureToCompletion(tmp, cap, "byteback_api_rec_resident");
    ASSERT_NE(session, nullptr) << bb_last_error();
    std::filesystem::create_directories(tmp.destDir);

    int64_t residentId = -1;
    {
        byteback::MetadataStore extra;
        ASSERT_TRUE(extra.open(tmp.dbPath));
        const int64_t scanId = extra.getLatestScanId();
        ASSERT_GT(scanId, 0);
        byteback::FileRecord rec;
        rec.name = "tiny.txt";
        rec.path = "/tiny.txt";
        rec.sizeBytes = 5;
        rec.source = "ntfs_mft";
        rec.residentData = {'h', 'e', 'l', 'l', 'o'};
        residentId = extra.insertFile(scanId, rec);
        ASSERT_GT(residentId, 0);
        extra.close();
    }

    RecoverProbe probe;
    const uint64_t ids[] = {static_cast<uint64_t>(residentId)};
    ASSERT_EQ(recoverWithRetry(session, ids, 1, tmp.destDir.c_str(),
                               recoverProgress, &probe, 15000), 0)
        << bb_last_error();

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
    while (probe.lastDone.load(std::memory_order_relaxed) < 1 &&
           std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(5));

    bb_scan_destroy(session);

    EXPECT_GE(probe.calls.load(), 1u) << "progress callback never fired";
    const auto outPath = std::filesystem::path(tmp.destDir) / "tiny.txt";
    ASSERT_TRUE(std::filesystem::exists(outPath)) << "resident output file missing";
    // Byte-exact: exactly the 5 resident bytes, no more, no less.
    EXPECT_EQ(std::filesystem::file_size(outPath), 5u);
    std::ifstream in(outPath, std::ios::binary);
    ASSERT_TRUE(in.good());
    std::string content((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(content, "hello");
}

TEST(ApiRecovery, DestOnEvidenceDiskRejected) {
    // H2 white-box: the guard must reject exactly the physical disk backing
    // the destination volume and nothing else. A physical-drive scan cannot
    // be fixture-generated (needs admin + real hardware — bb_scan_start
    // probe-opens the source synchronously and never reaches scanId creation
    // unprivileged), so the comparison runs against the REAL temp volume's
    // extents with fabricated source indices — the resolution machinery is
    // the live one, only the scan source is simulated.
    using byteback::api::DestEvidenceVerdict;
    const auto dir = bytebackTestTemp("byteback_api_rec_guard");
    std::filesystem::create_directories(dir);
    const std::string canon = byteback::api::canonicalizeExistingDir(dir.string());
    ASSERT_FALSE(canon.empty()) << "canonicalize failed for a real temp dir";

#ifdef _WIN32
    // GUID-path resolution probe: the temp volume must classify through the
    // GetVolumePathName + GetVolumeNameForVolumeMountPoint composition and
    // yield plausible disk numbers.
    const auto disks = byteback::api::destDiskNumbers(canon);
    ASSERT_TRUE(disks.has_value()) << "volume disk extents unresolvable for the temp volume";
    ASSERT_FALSE(disks->empty());
    for (const int d : *disks) {
        EXPECT_GE(d, 0);
        EXPECT_LT(d, 64) << "implausible disk number " << d;
    }
    // Every disk backing the temp volume counts as evidence when scanned.
    for (const int d : *disks) {
        EXPECT_EQ(byteback::api::destEvidenceVerdict(canon, d), DestEvidenceVerdict::evidence)
            << "dest on scanned disk " << d << " not rejected";
    }
    // A disk number that cannot exist on this machine is not evidence.
    EXPECT_EQ(byteback::api::destEvidenceVerdict(canon, 9999), DestEvidenceVerdict::clean);
    // Evidence-image scans (kScanImageDriveIndex == -2) are the documented
    // N/A exemption — the image is a static file, mirroring the bridge.
    EXPECT_EQ(byteback::api::destEvidenceVerdict(canon, -2), DestEvidenceVerdict::clean);

    // Fail-closed posture: inputs whose volume cannot be classified yield
    // unclassifiable for any physical-drive scan — a nonexistent drive
    // letter, a UNC shape, and a plain malformed string. (UNC never reaches
    // the guard in production — the policy blocklist rejects it first — this
    // pins the resolution behavior itself.)
    EXPECT_EQ(byteback::api::destEvidenceVerdict("\\\\?\\Z:\\nonexistent-bb", 0),
              DestEvidenceVerdict::unclassifiable);
    EXPECT_EQ(byteback::api::destEvidenceVerdict("\\\\?\\UNC\\server\\share\\out", 0),
              DestEvidenceVerdict::unclassifiable);
    EXPECT_EQ(byteback::api::destEvidenceVerdict("not-a-path-at-all", 0),
              DestEvidenceVerdict::unclassifiable);
    // The N/A exemption still applies even when unclassifiable — image scans
    // never trigger the guard at all.
    EXPECT_EQ(byteback::api::destEvidenceVerdict("\\\\?\\Z:\\nonexistent-bb", -2),
              DestEvidenceVerdict::clean);
#else
    // POSIX resolves through the mount table since phase 5A. Linux CI
    // containers put the temp tree on overlayfs (no backing block device —
    // resolution legitimately empty), so the strict backing pin is macOS,
    // where CI runs on real APFS storage.
    const auto disks = byteback::api::destDiskNumbers(canon);
#ifdef __APPLE__
    ASSERT_TRUE(disks.has_value()) << "macOS temp volume must resolve to its backing disk";
    ASSERT_FALSE(disks->empty());
#else
    if (!disks.has_value() || disks->empty()) {
        GTEST_SKIP() << "temp volume not disk-backed in this environment";
    }
#endif
    for (const int d : *disks) {
        EXPECT_EQ(byteback::api::destEvidenceVerdict(canon, d), DestEvidenceVerdict::evidence)
            << "dest on scanned disk " << d << " not rejected";
    }
    EXPECT_EQ(byteback::api::destEvidenceVerdict(canon, 9999), DestEvidenceVerdict::clean);
    EXPECT_EQ(byteback::api::destEvidenceVerdict(canon, -2), DestEvidenceVerdict::clean);
#endif
    std::filesystem::remove_all(dir);
}

TEST(ApiRecovery, CanonicalizationBypassRejected) {
    // H3 white-box: lexical volume identification is bypassable, canonical
    // volume identification is not. Both the extended-prefix disguise and a
    // junction must collapse onto the same canonical target — and the
    // evidence guard composed with canonicalization sees through them.
    const auto targetFs = bytebackTestTemp("byteback_api_rec_canon_target");
    std::filesystem::create_directories(targetFs);
    const std::string target = targetFs.string();
    const std::string canonTarget = byteback::api::canonicalizeExistingDir(target);
    ASSERT_FALSE(canonTarget.empty());

#ifdef _WIN32
    // Bypass attempt 1: \\?\ extended-length prefix. The lexical letter
    // regexes of a naive guard see a different string; canonicalization must
    // produce byte-identical output for both spellings.
    std::string extended = target;
    if (extended.size() >= 2 && extended[1] == ':') {
        for (char& c : extended) if (c == '/') c = '\\';
        extended = "\\\\?\\" + extended;
        const std::string canonExtended = byteback::api::canonicalizeExistingDir(extended);
        ASSERT_FALSE(canonExtended.empty()) << "extended-prefix form did not resolve";
        EXPECT_EQ(canonExtended, canonTarget) << "extended-prefix disguise survived canonicalization";
    } else {
        ADD_FAILURE() << "temp path shape unexpected, cannot build extended form: " << target;
    }

    // Bypass attempt 2: junction. A junction on volume X can point into
    // volume Y; only reparse resolution reveals the real volume. Junctions
    // need no admin rights (unlike symlinks).
    const auto linkFs = bytebackTestTemp("byteback_api_rec_canon_jlink");
    const std::string link = linkFs.string();
    std::filesystem::remove(linkFs); // mklink must create the entry itself
    std::string linkNative = link;
    std::string targetNative = target;
    for (char& c : linkNative) if (c == '/') c = '\\';
    for (char& c : targetNative) if (c == '/') c = '\\';
    const std::string cmd = "mklink /J \"" + linkNative + "\" \"" + targetNative + "\" >nul 2>&1";
    const int rc = std::system(cmd.c_str());
    ASSERT_EQ(rc, 0) << "junction creation failed (cmd mklink /J): " << link << " -> " << target;
    const std::string canonLink = byteback::api::canonicalizeExistingDir(link);
    ASSERT_FALSE(canonLink.empty()) << "canonicalize through junction failed";
    EXPECT_EQ(canonLink, canonTarget)
        << "junction disguise survived canonicalization: " << canonLink << " vs " << canonTarget;
    std::error_code ec;
    std::filesystem::remove(linkFs, ec); // removes the junction, not the target

    // Composition, end to end: the guard fed either spelling's canonical
    // form rejects the same evidence disk identically — no spelling escapes.
    const auto disks = byteback::api::destDiskNumbers(canonTarget);
    ASSERT_TRUE(disks.has_value());
    ASSERT_FALSE(disks->empty());
    using byteback::api::DestEvidenceVerdict;
    EXPECT_EQ(byteback::api::destEvidenceVerdict(canonTarget, disks->front()),
              DestEvidenceVerdict::evidence);
    EXPECT_EQ(byteback::api::destEvidenceVerdict(canonLink, disks->front()),
              DestEvidenceVerdict::evidence);
#else
    // POSIX canonicalization: realpath collapses symlinked components. The
    // bypass coverage is the canonicalize primitive itself — a nonexistent
    // path cannot canonicalize.
    EXPECT_TRUE(byteback::api::canonicalizeExistingDir("/nonexistent-bb-path").empty());
#endif
    std::filesystem::remove_all(targetFs);
}

TEST(ApiRecovery, ExtendedPrefixDestRecovers) {
#ifdef _WIN32
    // M1 pin: the write target is the validated canonical location even when
    // the caller spells the destination through a \\?\ extended prefix —
    // recovery must succeed and land exactly there.
    ApiRecoveryTemp tmp("byteback_api_rec_extprefix");
    ScanCapture cap;
    bb_scan_session* session = scanFixtureToCompletion(tmp, cap, "byteback_api_rec_extprefix");
    ASSERT_NE(session, nullptr) << bb_last_error();
    ASSERT_TRUE(cap.sawTest.load());
    std::filesystem::create_directories(tmp.destDir);

    std::string extended = tmp.destDir;
    for (char& c : extended) if (c == '/') c = '\\';
    ASSERT_TRUE(extended.size() >= 2 && extended[1] == ':') << extended;
    extended = "\\\\?\\" + extended;

    RecoverProbe probe;
    const uint64_t ids[] = {cap.testId};
    ASSERT_EQ(recoverWithRetry(session, ids, 1, extended.c_str(),
                               recoverProgress, &probe, 15000), 0)
        << bb_last_error();

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
    while (probe.lastDone.load(std::memory_order_relaxed) < 1 &&
           std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(5));

    bb_scan_destroy(session);

    EXPECT_GE(probe.calls.load(), 1u);
    const auto outPath = std::filesystem::path(tmp.destDir) / "TEST.TXT";
    ASSERT_TRUE(std::filesystem::exists(outPath))
        << "output missing at the real location after extended-prefix recovery";
    std::ifstream in(outPath, std::ios::binary);
    std::string content((std::istreambuf_iterator<char>(in)), {});
    EXPECT_EQ(content, "Hello FAT16");
#else
    GTEST_SKIP() << "extended-length prefixes are a Windows path form";
#endif
}

TEST(ApiRecovery, LongLocalDestinationWithoutExplicitPrefixRecovers) {
#ifdef _WIN32
    namespace fs = std::filesystem;
    ApiRecoveryTemp tmp("byteback_api_rec_long_dest");
    const auto base = fs::absolute(byteback::utf8Path(tmp.destDir)).make_preferred();
    const auto extended = fs::path(L"\\\\?\\" + base.wstring());
    struct Cleanup {
        fs::path path;
        ~Cleanup() {
            std::error_code ec;
            fs::remove_all(path, ec);
        }
    } cleanup{extended};
    const auto relative = fs::path(std::wstring(110, L'a')) / std::wstring(110, L'b') /
                          (std::wstring(110, L'c') + L"\u0131");
    const auto destination = base / relative;
    ASSERT_GT(destination.wstring().size(), 260u);
    ASSERT_TRUE(fs::create_directories(extended / relative));
    const auto utf8 = byteback::pathToUtf8(destination);
    const auto canonical = byteback::api::canonicalizeExistingDir(utf8);
    ASSERT_FALSE(canonical.empty());
    const auto baseDisks = byteback::api::destDiskNumbers(
        byteback::api::canonicalizeExistingDir(byteback::pathToUtf8(base)));
    ASSERT_TRUE(baseDisks.has_value());
    for (int disk : *baseDisks) {
        EXPECT_EQ(byteback::api::destEvidenceVerdict(canonical, disk),
                  byteback::api::DestEvidenceVerdict::evidence);
    }

    ScanCapture cap;
    RecoverProbe probe;
    const std::unique_ptr<bb_scan_session, decltype(&bb_scan_destroy)> session(
        scanFixtureToCompletion(tmp, cap, "byteback_api_rec_long_dest"), bb_scan_destroy);
    ASSERT_NE(session.get(), nullptr) << bb_last_error();
    const uint64_t ids[] = {cap.testId};
    ASSERT_EQ(recoverWithRetry(session.get(), ids, 1, utf8.c_str(), recoverProgress, &probe, 500), 0)
        << bb_last_error();
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
    while (probe.lastDone.load() < 1 && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    ASSERT_EQ(probe.lastDone.load(), 1u);
    std::ifstream recovered(extended / relative / "TEST.TXT", std::ios::binary);
    ASSERT_TRUE(recovered.good());
    EXPECT_EQ(std::string((std::istreambuf_iterator<char>(recovered)), {}), "Hello FAT16");
#else
    GTEST_SKIP() << "Windows MAX_PATH compatibility";
#endif
}

TEST(ApiRecovery, DestSystemLocationsRejected) {
    // Q2/Q3: the shell's system+persistence blocklist, enforced at the facade
    // boundary. White-box table first — destPolicyViolation is a pure string
    // function over the canonical form, so the comparison matrix needs no
    // filesystem fixtures.
#ifdef _WIN32
    const std::string sysRoot = [] {
        const char* v = std::getenv("SystemRoot");
        return v && v[0] ? std::string(v) : std::string("C:\\Windows");
    }();
    const std::string programFiles = [] {
        const char* v = std::getenv("ProgramFiles");
        return v && v[0] ? std::string(v) : std::string("C:\\Program Files");
    }();
    using byteback::api::destPolicyViolation;
    // Exact root, subdirectory and case-variant all blocked.
    EXPECT_NE(destPolicyViolation("\\\\?\\" + sysRoot), nullptr);
    EXPECT_NE(destPolicyViolation("\\\\?\\" + sysRoot + "\\System32"), nullptr);
    std::string mixed = "\\\\?\\" + sysRoot;
    for (char& c : mixed) c = static_cast<char>(::toupper(c));
    EXPECT_NE(destPolicyViolation(mixed), nullptr) << "case variant escaped";
    EXPECT_NE(destPolicyViolation("\\\\?\\" + programFiles), nullptr);
    // Startup folders are persistence locations: blocked without exception.
    if (const char* appData = std::getenv("APPDATA")) {
        EXPECT_NE(destPolicyViolation("\\\\?\\" + std::string(appData) +
                                      "\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"), nullptr);
    }
    if (const char* programData = std::getenv("ProgramData")) {
        EXPECT_NE(destPolicyViolation("\\\\?\\" + std::string(programData) +
                                      "\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp"), nullptr);
    }
    // Network shares are not writable recovery destinations.
    EXPECT_NE(destPolicyViolation("\\\\?\\UNC\\server\\share\\out"), nullptr);
    // Drive roots and ordinary user dirs stay allowed.
    EXPECT_EQ(destPolicyViolation("\\\\?\\C:\\"), nullptr);
    EXPECT_EQ(destPolicyViolation("\\\\?\\D:\\Recovered"), nullptr);

    // End to end. The plain spelling is already caught by the engine's
    // lexical destDirIsSafe; the proof that the CANONICAL blocklist fires is
    // the "\\?\"-wrapped spelling, which defeats the lexical prefix check
    // but not canonicalization. Nothing is ever written — the policy check
    // precedes the writability probe.
    ApiRecoveryTemp tmp("byteback_api_rec_sysroot");
    ScanCapture cap;
    bb_scan_session* session = scanFixtureToCompletion(tmp, cap, "byteback_api_rec_sysroot");
    ASSERT_NE(session, nullptr) << bb_last_error();
    ASSERT_TRUE(cap.sawTest.load());
    const uint64_t ids[] = {cap.testId};
    EXPECT_LT(bb_recover_files(session, ids, 1, sysRoot.c_str(), recoverProgress, nullptr, nullptr), 0)
        << "plain SystemRoot spelling must be rejected";
    std::string extended = sysRoot;
    for (char& c : extended) if (c == '/') c = '\\';
    if (extended.size() >= 2 && extended[1] == ':') {
        extended = "\\\\?\\" + extended;
        EXPECT_LT(bb_recover_files(session, ids, 1, extended.c_str(), recoverProgress, nullptr, nullptr), 0);
        const std::string err = bb_last_error();
        EXPECT_FALSE(err.empty());
        EXPECT_NE(err.find("system root"), std::string::npos) << err;
    }
    bb_scan_destroy(session);
#else
    using byteback::api::destPolicyViolation;
    EXPECT_EQ(destPolicyViolation("/tmp/out"), nullptr);
    EXPECT_EQ(destPolicyViolation("\\\\?\\C:\\Windows"), nullptr)
        << "Windows path forms mean nothing on POSIX";
#endif
}

TEST(ApiRecovery, DestUnwritableRejected) {
    // Q-spec note: existence is not write access. An existing but unwritable
    // destination must fail synchronously with a thread-local error rather
    // than surface as unattributable per-file worker failures.
    ApiRecoveryTemp tmp("byteback_api_rec_unwritable");
    ScanCapture cap;
    bb_scan_session* session = scanFixtureToCompletion(tmp, cap, "byteback_api_rec_unwritable");
    ASSERT_NE(session, nullptr) << bb_last_error();
    ASSERT_TRUE(cap.sawTest.load());

    const auto roDirFs = bytebackTestTemp("byteback_api_rec_ro_dir");
    std::filesystem::create_directories(roDirFs);
    const std::string roDir = roDirFs.string();
#ifdef _WIN32
    // Deny write-data to Everyone — explicit denies bind administrators too,
    // so the test is stable under elevation. WD is deliberately narrow: the
    // blanket (W) deny also blocks opening the directory itself (verified
    // empirically), which would reject at canonicalization instead of
    // exercising the writability probe. The dir stays deletable: deletion
    // needs write on the PARENT, not the child.
    std::string nativeDir = roDir;
    for (char& c : nativeDir) if (c == '/') c = '\\';
    const std::string cmd = "icacls \"" + nativeDir + "\" /deny *S-1-1-0:(OI)(CI)(WD) >nul 2>&1";
    const int rc = std::system(cmd.c_str());
    ASSERT_EQ(rc, 0) << "icacls deny failed";
    bool aclReset = false;
    auto cleanup = [&] {
        if (!aclReset) {
            const std::string undo = "icacls \"" + nativeDir + "\" /reset >nul 2>&1";
            std::system(undo.c_str());
            aclReset = true;
        }
        std::error_code ec;
        std::filesystem::remove_all(roDirFs, ec);
    };
#else
    ASSERT_EQ(::chmod(roDir.c_str(), 0500), 0) << "chmod failed";
    auto cleanup = [&] {
        ::chmod(roDir.c_str(), 0700);
        std::error_code ec;
        std::filesystem::remove_all(roDirFs, ec);
    };
#endif

    const uint64_t ids[] = {cap.testId};
    EXPECT_LT(bb_recover_files(session, ids, 1, roDir.c_str(), recoverProgress, nullptr, nullptr), 0);
    const std::string err = bb_last_error();
    EXPECT_FALSE(err.empty());
    EXPECT_NE(err.find("writable"), std::string::npos) << err;

    bb_scan_destroy(session);
    cleanup();
}

TEST(ApiRecovery, PerFileFailureVisibleInResultCallback) {
    // M8 pin: per-file failure is visible in the ABI. Deleting the evidence
    // image after scan completion makes every binding fail on the worker:
    // the result callback must report BB_RECOVER_SOURCE_GONE for the exact
    // file id, progress still counts the processed attempt, and no output
    // exists.
    ApiRecoveryTemp tmp("byteback_api_rec_partial");
    ScanCapture cap;
    bb_scan_session* session = scanFixtureToCompletion(tmp, cap, "byteback_api_rec_partial");
    ASSERT_NE(session, nullptr) << bb_last_error();
    ASSERT_TRUE(cap.sawTest.load());
    std::filesystem::create_directories(tmp.destDir);

    std::error_code ec;
    ASSERT_TRUE(std::filesystem::remove(tmp.imagePath, ec))
        << "image still locked after scan completion — binding assumptions changed";

    ResultProbe rp;
    const uint64_t ids[] = {cap.testId};
    ASSERT_EQ(bb_recover_files(session, ids, 1, tmp.destDir.c_str(),
                               nullptr, captureResult, &rp), 0)
        << bb_last_error();

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
    while (rp.calls.load(std::memory_order_relaxed) < 1 &&
           std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(5));

    bb_scan_destroy(session);

    ASSERT_GE(rp.calls.load(), 1u) << "per-file result never fired";
    EXPECT_EQ(rp.lastStatus.load(), static_cast<int>(BB_RECOVER_SOURCE_GONE))
        << "dead source must surface as SOURCE_GONE, not vanish into progress";
    EXPECT_EQ(rp.lastId.load(), cap.testId) << "result must echo the requested file id";
    EXPECT_FALSE(std::filesystem::exists(std::filesystem::path(tmp.destDir) / "TEST.TXT"))
        << "output exists for a recovery whose source was gone";
}

TEST(ApiScanReset, RecoveryCannotResolvePreResetIds) {
    // N2: a metadata-incomplete resume re-walks the tables and replaces the
    // results generation — BB_SCAN_EVENT_RESET invalidates every id streamed
    // before it, and the invalidation must be enforced, not just documented:
    // the generation boundary (row clear + watermark inside the resolution
    // lock) must already be in place when RESET fires, so no recovery call
    // racing the reset can resolve pre-reset rows. The white-box half pins
    // exactly that ordering: at the moment the RESET callback runs, the old
    // generation's rows must already be gone from the scan db. Pre-fix the
    // event fires BEFORE the rows are cleared, so this test fails there.
    ApiRecoveryTemp tmp("byteback_api_reset");
    auto fatVol = byteback::testfix::buildFat16Volume();
    auto disk = byteback::testfix::buildMbrDiskWithFatPartition(fatVol, 2048);
    tmp.imagePath = writeImage(disk, "byteback_api_reset");

    struct ResetProbe {
        std::atomic<bool> latchEntered{false};
        std::atomic<bool> latchRelease{false};
        std::atomic<bool> latchUsed{false};
        std::atomic<bool> paused{false};
        std::atomic<bool> resetSeen{false};
        std::atomic<bool> rowsGoneAtReset{false};
        std::atomic<bool> rowsPresentAtReset{false};
        std::atomic<bool> completed{false};
        // Scan-thread-only writes; the scan thread is the sole writer of all
        // of these and the test reads them after the events that order them.
        uint64_t preResetId = 0;
        uint64_t postResetId = 0;
        // Written before the scan starts, read-only afterwards — the events
        // callback is a plain function pointer and cannot capture.
        std::string dbPath;
    } rp;
    rp.dbPath = tmp.dbPath;

    // Latch the scan inside the first progress tick that reports a found
    // file: the scan is then provably mid-metadata (the metadata-complete
    // checkpoint only fires after the whole quick-scan leg returns, which a
    // checkpoint-stop prevents), and generation 1 provably contains at least
    // one streamed file id.
    const auto progressCb = [](const bb_scan_progress* p, void* user) {
        auto* x = static_cast<ResetProbe*>(user);
        if (p && p->files_found > 0 &&
            !x->latchUsed.exchange(true, std::memory_order_acq_rel)) {
            x->latchEntered.store(true, std::memory_order_release);
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
            while (!x->latchRelease.load(std::memory_order_acquire) &&
                   std::chrono::steady_clock::now() < deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    };
    const auto resultsCb = [](const bb_file_entry* batch, uint32_t count, void* user) {
        auto* x = static_cast<ResetProbe*>(user);
        if (!batch) return;
        for (uint32_t i = 0; i < count; ++i) {
            if (!x->resetSeen.load(std::memory_order_acquire)) {
                if (x->preResetId == 0) x->preResetId = batch[i].file_id;
            } else {
                if (x->postResetId == 0) x->postResetId = batch[i].file_id;
            }
        }
    };
    const auto eventsCb = [](bb_scan_event_kind kind, const char*, void* user) {
        auto* x = static_cast<ResetProbe*>(user);
        if (kind == BB_SCAN_EVENT_PAUSED) {
            x->paused.store(true, std::memory_order_release);
        } else if (kind == BB_SCAN_EVENT_RESET) {
            // White-box ordering pin: RESET must fire only after the
            // generation boundary is in place — the old rows are already
            // cleared, so a resolution starting now cannot load them even by
            // racing. Read through an independent connection exactly like
            // ResidentRecordRecoversByteExact writes through one.
            byteback::MetadataStore extra;
            if (extra.open(x->dbPath)) {
                const int64_t scanId = extra.getLatestScanId();
                const auto rows = extra.getFiles(scanId, 0, 8);
                if (rows.empty()) x->rowsGoneAtReset.store(true, std::memory_order_release);
                else x->rowsPresentAtReset.store(true, std::memory_order_release);
                extra.close();
            }
            x->resetSeen.store(true, std::memory_order_release);
        } else if (kind == BB_SCAN_EVENT_COMPLETED) {
            x->completed.store(true, std::memory_order_release);
        }
    };

    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 1; // only deep scans resume
    opts.db_path = tmp.dbPath.c_str();
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ASSERT_EQ(bb_scan_start(session, progressCb, resultsCb, eventsCb, &rp), 0) << bb_last_error();

    ASSERT_TRUE(waitFor(rp.latchEntered, 15000))
        << "scan never reported a found file in its progress feed";
    ASSERT_EQ(bb_scan_pause(session), 0) << bb_last_error();
    rp.latchRelease.store(true, std::memory_order_release);

    ASSERT_TRUE(waitFor(rp.paused, 15000)) << "scan never reached the paused state";
    ASSERT_NE(rp.preResetId, 0u) << "no pre-reset file id was streamed before the pause";

    ASSERT_EQ(bb_scan_resume(session), 0) << bb_last_error();
    ASSERT_TRUE(waitFor(rp.completed, 30000)) << "resumed scan never completed";
    ASSERT_TRUE(rp.resetSeen.load()) << "metadata-incomplete resume never fired RESET";
    ASSERT_NE(rp.postResetId, 0u) << "no replacement-generation file id was streamed";

    // The ordering half of the fix: at RESET fire time the old rows must be
    // gone already. Pre-fix the event precedes the clear, so rowsPresentAtReset
    // is set instead and this assertion fails.
    EXPECT_TRUE(rp.rowsGoneAtReset.load())
        << "generation boundary not in place when RESET fired";
    EXPECT_FALSE(rp.rowsPresentAtReset.load())
        << "pre-reset rows still in the scan db when RESET fired";

    // The contract half: an id from the dead generation fails resolution,
    // while a replacement-generation id still resolves.
    std::filesystem::create_directories(tmp.destDir);
    const uint64_t deadIds[] = {rp.preResetId};
    EXPECT_LT(bb_recover_files(session, deadIds, 1, tmp.destDir.c_str(),
                               nullptr, nullptr, nullptr), 0)
        << "pre-reset id resolved after the generation reset";
    const std::string err = bb_last_error();
    EXPECT_NE(err.find("not in scan results"), std::string::npos) << err;

    const uint64_t liveIds[] = {rp.postResetId};
    EXPECT_EQ(bb_recover_files(session, liveIds, 1, tmp.destDir.c_str(),
                               nullptr, nullptr, nullptr), 0)
        << "post-reset id must still resolve: " << bb_last_error();

    bb_scan_destroy(session);
}

TEST(ApiScanReset, GenerationCheckAndLockAreLoadBearing) {
    // M3 mutation harness: the end-to-end reset test passes even with the
    // watermark and the resolution lock deleted, because post-reset
    // resolution fails on plain row deletion alone. This white-box pin
    // kills both mutations directly:
    //  1. generation check — with the watermark covering a LIVE row, the
    //     resolution must fail even though the row still exists in the db;
    //     deleting the watermark comparison makes this resolution pass.
    //  2. serialization — a resolution issued while the reset critical
    //     section is held must block behind it; deleting resolveMu lets it
    //     sail through inside the observation window.
    ApiRecoveryTemp tmp("byteback_api_resetwb");
    ScanCapture cap;
    bb_scan_session* session = scanFixtureToCompletion(tmp, cap, "byteback_api_resetwb");
    ASSERT_NE(session, nullptr) << bb_last_error();
    ASSERT_NE(cap.testId, 0u);
    std::filesystem::create_directories(tmp.destDir);

    const uint64_t ids[] = {cap.testId};

    // (1) The scan is complete and quiescent, so plain writes to the
    // generation state race nothing. Watermark exactly covering the live
    // row must reject it even though the row is still in the scan db.
    session->resetWatermark = cap.testId;
    EXPECT_LT(bb_recover_files(session, ids, 1, tmp.destDir.c_str(),
                               nullptr, nullptr, nullptr), 0)
        << "watermark-covered live id resolved — generation check missing";
    const std::string err = bb_last_error();
    EXPECT_NE(err.find("not in scan results"), std::string::npos) << err;
    session->resetWatermark = 0;

    // (2) Hold the reset critical section: a concurrent resolution must
    // queue behind it, not interleave with a generation reset. 300 ms is
    // far beyond validation+resolution time on any CI host, and the
    // failure mode without the lock is completion in single milliseconds.
    session->resolveMu.lock();
    std::atomic<bool> done{false};
    std::atomic<int> rc{-1};
    std::thread resThread([&] {
        rc.store(bb_recover_files(session, ids, 1, tmp.destDir.c_str(),
                                  nullptr, nullptr, nullptr),
                 std::memory_order_release);
        done.store(true, std::memory_order_release);
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    EXPECT_FALSE(done.load(std::memory_order_acquire))
        << "resolution not serialized behind the generation-reset lock";
    session->resolveMu.unlock();
    resThread.join();
    EXPECT_TRUE(done.load(std::memory_order_acquire));
    EXPECT_EQ(rc.load(std::memory_order_acquire), 0)
        << "resolution must proceed once the reset lock releases: " << bb_last_error();

    bb_scan_destroy(session);
}

TEST(ApiRecovery, PreserveStructureAndConflictPolicies) {
    namespace fs = std::filesystem;
    ApiRecoveryTemp tmp("byteback_api_rec_struct_conflict");
    ScanCapture cap;
    bb_scan_session* session = scanFixtureToCompletion(tmp, cap, "byteback_api_rec_struct_conflict");
    ASSERT_NE(session, nullptr) << bb_last_error();
    fs::create_directories(tmp.destDir);

    // Insert a resident file carrying traversal and a Windows reserved segment in its path.
    byteback::FileRecord evil;
    evil.name = "safe.txt";
    evil.path = "C:\\..\\..\\CON\\nested\\safe.txt";
    evil.extension = "txt";
    evil.category = "Document";
    evil.source = "ntfs_mft";
    evil.status = 0;
    evil.confidence = 95;
    const std::string payload = "recovered-payload";
    evil.residentData.assign(payload.begin(), payload.end());
    evil.sizeBytes = evil.residentData.size();
    const int64_t evilId = session->store.insertFile(session->scanId, evil);
    ASSERT_GT(evilId, 0);

    struct BatchSeen {
        std::atomic<bool> done{false};
        bb_recover_status status = BB_RECOVER_WRITE_FAILED;
        std::string outPath;
    };
    auto runOne = [&](const bb_recover_options& ropts, BatchSeen& seen) {
        const uint64_t ids[] = {static_cast<uint64_t>(evilId)};
        auto prog = [](uint32_t d, uint32_t t, void* u) {
            if (d >= t) static_cast<BatchSeen*>(u)->done.store(true);
        };
        auto res = [](const bb_recover_result* r, void* u) {
            auto* b = static_cast<BatchSeen*>(u);
            b->status = r->status;
            b->outPath = r->path;
        };
        ASSERT_EQ(bb_recover_files_ex(session, ids, 1, tmp.destDir.c_str(), &ropts, prog, res, &seen), 0)
            << bb_last_error();
        const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (!seen.done.load() && std::chrono::steady_clock::now() < dl)
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        ASSERT_TRUE(seen.done.load());
    };

    // 1. Preserve structure sanitizes traversal + reserved segment ("CON" -> "CON_dir").
    const fs::path expectedPath = fs::path(tmp.destDir) / "CON_dir" / "nested" / "safe.txt";
    {
        BatchSeen seen;
        bb_recover_options ropts{1, BB_CONFLICT_RENAME};
        runOne(ropts, seen);
        EXPECT_EQ(seen.status, BB_RECOVER_OK);
        ASSERT_TRUE(fs::exists(expectedPath)) << "missing structured output: " << seen.outPath;
    }

    // 2. BB_CONFLICT_SKIP leaves a sentinel at expectedPath untouched and reports SKIPPED.
    {
        std::ofstream(expectedPath, std::ios::binary | std::ios::trunc) << "keep-me";
        BatchSeen seen;
        bb_recover_options ropts{1, BB_CONFLICT_SKIP};
        runOne(ropts, seen);
        EXPECT_EQ(seen.status, BB_RECOVER_SKIPPED);
        std::ifstream in(expectedPath, std::ios::binary);
        EXPECT_EQ(std::string((std::istreambuf_iterator<char>(in)), {}), "keep-me");
    }

    // 3. BB_CONFLICT_OVERWRITE replaces the existing regular file with recovered bytes.
    {
        BatchSeen seen;
        bb_recover_options ropts{1, BB_CONFLICT_OVERWRITE};
        runOne(ropts, seen);
        EXPECT_EQ(seen.status, BB_RECOVER_OK);
        std::ifstream in(expectedPath, std::ios::binary);
        EXPECT_EQ(std::string((std::istreambuf_iterator<char>(in)), {}), payload);
    }

    // 4. BB_CONFLICT_RENAME keeps original and creates safe_1.txt.
    {
        BatchSeen seen;
        bb_recover_options ropts{1, BB_CONFLICT_RENAME};
        runOne(ropts, seen);
        EXPECT_EQ(seen.status, BB_RECOVER_OK);
        EXPECT_TRUE(fs::exists(expectedPath.parent_path() / "safe_1.txt"));
    }

    // 5. Paged byte read via bb_read_file_range at non-zero offset.
    uint8_t slice[16]{};
    uint32_t got = 0;
    ASSERT_EQ(bb_read_file_range(session, static_cast<uint64_t>(evilId), 10, 7, slice, &got), 0)
        << bb_last_error();
    ASSERT_EQ(got, 7u);
    EXPECT_EQ(std::string(reinterpret_cast<const char*>(slice), got), "payload");
    ASSERT_EQ(bb_read_file_range(session, static_cast<uint64_t>(evilId), 999, 7, slice, &got), 0);
    EXPECT_EQ(got, 0u);

    // 6. Folder tree aggregation, folder_prefix filtering, timeline & bad-sector queries.
    bb_folder_entry folders[16]{};
    uint32_t folderCount = 0;
    uint32_t gen = 0;
    ASSERT_EQ(bb_query_folders(session, folders, 16, &folderCount, &gen), 0) << bb_last_error();
    EXPECT_GT(folderCount, 0u);

    bb_file_filter ff{};
    ff.status = -1;
    ff.folder_prefix = "C:\\..\\..\\CON\\nested";
    uint64_t prefixedCount = 0;
    ASSERT_EQ(bb_count_files_ex(session, &ff, &prefixedCount, &gen), 0) << bb_last_error();
    EXPECT_EQ(prefixedCount, 1u);

    bb_timeline_event tEvents[8]{};
    uint32_t tCount = 0;
    ASSERT_EQ(bb_query_timeline(session, 0, 8, tEvents, &tCount), 0) << bb_last_error();

    uint64_t badLbas[8]{};
    uint32_t badReturned = 0;
    uint64_t badTotal = 999;
    ASSERT_EQ(bb_scan_bad_sectors(session, &badTotal, badLbas, 8, &badReturned), 0) << bb_last_error();
    EXPECT_EQ(badTotal, 0u);

    int ewfOk = 1;
    char md5Hex[40]{};
    EXPECT_LT(bb_ewf_verify("nonexistent_image.E01", md5Hex, sizeof(md5Hex), &ewfOk), 0);

    bb_scan_destroy(session);
}

TEST(ApiRecovery, RepairFlagProducesSidecarAndBitExactDefault) {
    namespace fs = std::filesystem;
    ApiRecoveryTemp tmp("byteback_api_rec_repair");
    ScanCapture cap;
    bb_scan_session* session = scanFixtureToCompletion(tmp, cap, "byteback_api_rec_repair");
    ASSERT_NE(session, nullptr) << bb_last_error();
    fs::create_directories(tmp.destDir);

    // Resident truncated JPEG: valid structure, missing FF D9.
    std::vector<uint8_t> jpeg = {
        0xFF, 0xD8,                         // SOI
        0xFF, 0xDB, 0x00, 0x03, 0x00,       // DQT (minimal)
        0xFF, 0xC0, 0x00, 0x0B, 0x08,       // SOF0 len 11, precision 8
        0x00, 0x08, 0x00, 0x08,             // 8x8
        0x01, 0x01, 0x11, 0x00,             // 1 component
        0xFF, 0xDA, 0x00, 0x02,             // SOS len 2
    };
    for (int i = 0; i < 20; ++i) jpeg.push_back(0x11); // scan bytes, NO EOI

    byteback::FileRecord rec;
    rec.name = "photo.jpg";
    rec.extension = "jpg";
    rec.category = "Image";
    rec.source = "ntfs_mft";
    rec.status = 0;
    rec.confidence = 95;
    rec.residentData = jpeg;
    rec.sizeBytes = static_cast<int64_t>(jpeg.size());
    const int64_t recId = session->store.insertFile(session->scanId, rec);
    ASSERT_GT(recId, 0);

    struct Seen {
        std::atomic<bool> done{false};
        bb_recover_status status = BB_RECOVER_WRITE_FAILED;
        int repaired = -1;
        std::string outPath;
    };
    auto runOne = [&](const bb_recover_options& ropts, Seen& seen) {
        const uint64_t ids[] = {static_cast<uint64_t>(recId)};
        auto prog = [](uint32_t d, uint32_t t, void* u) {
            if (d >= t) static_cast<Seen*>(u)->done.store(true);
        };
        auto res = [](const bb_recover_result* r, void* u) {
            auto* b = static_cast<Seen*>(u);
            b->status = r->status;
            b->repaired = r->repaired;
            b->outPath = r->path;
        };
        ASSERT_EQ(bb_recover_files_ex(session, ids, 1, tmp.destDir.c_str(), &ropts, prog, res, &seen), 0)
            << bb_last_error();
        const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (!seen.done.load() && std::chrono::steady_clock::now() < dl)
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        ASSERT_TRUE(seen.done.load());
    };

    // 1. Opted in: repaired flag set, sidecar exists and ends with FF D9,
    //    primary output stays bit-exact with the source bytes.
    {
        Seen seen;
        bb_recover_options ropts{0, BB_CONFLICT_RENAME, 1};
        runOne(ropts, seen);
        ASSERT_EQ(seen.status, BB_RECOVER_OK);
        EXPECT_EQ(seen.repaired, 1) << "result must flag the sidecar";
        ASSERT_FALSE(seen.outPath.empty());
        const fs::path primary(seen.outPath);
        std::ifstream pin(primary, std::ios::binary);
        const std::vector<uint8_t> primaryBytes((std::istreambuf_iterator<char>(pin)), {});
        ASSERT_EQ(primaryBytes.size(), jpeg.size());
        EXPECT_EQ(std::memcmp(primaryBytes.data(), jpeg.data(), jpeg.size()), 0)
            << "primary output must stay bit-exact even when repair is enabled";

        // Find the sidecar next to the primary.
        const std::string stem = primary.stem().string();
        bool found = false;
        for (const auto& e : fs::directory_iterator(primary.parent_path())) {
            if (e.path().stem().string().find("_repaired") != std::string::npos) {
                std::ifstream rin(e.path(), std::ios::binary);
                const std::vector<uint8_t> rb((std::istreambuf_iterator<char>(rin)), {});
                ASSERT_GE(rb.size(), 2u);
                EXPECT_EQ(rb[rb.size() - 2], 0xFF);
                EXPECT_EQ(rb.back(), 0xD9);
                found = true;
            }
        }
        EXPECT_TRUE(found) << "no _repaired sidecar written";
    }

    // 2. Default (flag 0): no repair, no sidecar.
    {
        ApiRecoveryTemp tmp2("byteback_api_rec_norepair");
        fs::create_directories(tmp2.destDir);
        Seen seen;
        bb_recover_options ropts{0, BB_CONFLICT_RENAME, 0};
        const uint64_t ids[] = {static_cast<uint64_t>(recId)};
        auto prog = [](uint32_t d, uint32_t t, void* u) {
            if (d >= t) static_cast<Seen*>(u)->done.store(true);
        };
        auto res = [](const bb_recover_result* r, void* u) {
            auto* b = static_cast<Seen*>(u);
            b->status = r->status;
            b->repaired = r->repaired;
            b->outPath = r->path;
        };
        ASSERT_EQ(bb_recover_files_ex(session, ids, 1, tmp2.destDir.c_str(), &ropts, prog, res, &seen), 0)
            << bb_last_error();
        const auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (!seen.done.load() && std::chrono::steady_clock::now() < dl)
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        ASSERT_TRUE(seen.done.load());
        ASSERT_EQ(seen.status, BB_RECOVER_OK);
        EXPECT_EQ(seen.repaired, 0);
        bool sidecar = false;
        for (const auto& e : fs::directory_iterator(tmp2.destDir)) {
            if (e.path().stem().string().find("_repaired") != std::string::npos) sidecar = true;
        }
        EXPECT_FALSE(sidecar) << "sidecar must never appear without the opt-in";
    }

    bb_scan_destroy(session);
}
