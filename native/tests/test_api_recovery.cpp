// Contract tests for the plain-C facade (byteback_api.h) recovery gate.
// Fixture pattern mirrors test_api_scan.cpp: the FAT16 volume image is
// scanned through the facade, the TEST.TXT entry path is captured from the
// result callback exactly as a shell consumer would receive it, and that
// path is fed back into bb_recover_files.
#include "byteback_api.h"
#include "fixtures/volume_fixtures.h"
#include "test_temp_path.h"

#include <gtest/gtest.h>
#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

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
// out (path verbatim, as the shell would pass it back) plus its size.
struct ScanCapture {
    std::atomic<bool> completed{false};
    std::atomic<bool> sawTest{false};
    // Scan-thread-only writes; read after the scan thread is joined or the
    // completion ordering discussed in recoverOneFile applies.
    std::string testPath;
    uint64_t testSize = 0;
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
    if (bb_scan_start(session, captureProgress, captureResults, &cap) != 0) {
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
int recoverWithRetry(bb_scan_session* session, const char** paths, uint32_t count,
                     const char* destDir, bb_recover_progress_cb cb, void* user,
                     int timeoutMs) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    int rc = -1;
    do {
        rc = bb_recover_files(session, paths, count, destDir, cb, user);
        if (rc == 0) return 0;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    } while (std::chrono::steady_clock::now() < deadline);
    return rc;
}

} // namespace

TEST(ApiRecovery, RecoverOneFileWritesPayload) {
    ApiRecoveryTemp tmp("byteback_api_rec_basic");
    ScanCapture cap;
    bb_scan_session* session = scanFixtureToCompletion(tmp, cap, "byteback_api_rec_basic");
    ASSERT_NE(session, nullptr) << bb_last_error();
    ASSERT_TRUE(cap.sawTest.load()) << "TEST.TXT not surfaced through bb_result_cb";
    ASSERT_FALSE(cap.testPath.empty());
    std::filesystem::create_directories(tmp.destDir);

    RecoverProbe probe;
    const char* paths[] = {cap.testPath.c_str()};
    ASSERT_EQ(recoverWithRetry(session, paths, 1, tmp.destDir.c_str(),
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

TEST(ApiRecovery, NonExistentDestRejected) {
    ApiRecoveryTemp tmp("byteback_api_rec_bdest");
    ScanCapture cap;
    bb_scan_session* session = scanFixtureToCompletion(tmp, cap, "byteback_api_rec_bdest");
    ASSERT_NE(session, nullptr) << bb_last_error();
    ASSERT_TRUE(cap.sawTest.load());
    // destDir deliberately never created.
    const auto missing = (std::filesystem::path(tmp.destDir) / "no_such_dir").string();

    const char* paths[] = {cap.testPath.c_str()};
    EXPECT_LT(bb_recover_files(session, paths, 1, missing.c_str(), nullptr, nullptr), 0);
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

    const char* paths[] = {"/NOPE/MISSING.BIN"};
    // Same retry loop as the happy path: a NOT-found verdict must be stable
    // across the whole window, so assert every attempt fails. One attempt
    // after the scan-completed wait is enough in practice — the db flush is
    // long done — but resolution of a truly-absent path cannot false-pass.
    EXPECT_LT(bb_recover_files(session, paths, 1, tmp.destDir.c_str(), nullptr, nullptr), 0);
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

    const char* paths[] = {"/TEST.TXT"};
    EXPECT_LT(bb_recover_files(session, paths, 1, tmp.destDir.c_str(), nullptr, nullptr), 0);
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

    const char* paths[] = {cap.testPath.c_str()};

    EXPECT_LT(bb_recover_files(nullptr, paths, 1, tmp.destDir.c_str(), nullptr, nullptr), 0);
    EXPECT_STRNE(bb_last_error(), "");

    EXPECT_LT(bb_recover_files(session, nullptr, 1, tmp.destDir.c_str(), nullptr, nullptr), 0);
    EXPECT_STRNE(bb_last_error(), "");

    EXPECT_LT(bb_recover_files(session, paths, 0, tmp.destDir.c_str(), nullptr, nullptr), 0);
    EXPECT_STRNE(bb_last_error(), "");

    EXPECT_LT(bb_recover_files(session, paths, 1, nullptr, nullptr, nullptr), 0);
    EXPECT_STRNE(bb_last_error(), "");

    EXPECT_LT(bb_recover_files(session, paths, 1, "", nullptr, nullptr), 0);
    EXPECT_STRNE(bb_last_error(), "");

    // Traversal destination must not pass the safety gate.
    const std::string evil = tmp.destDir + "/../escape";
    EXPECT_LT(bb_recover_files(session, paths, 1, evil.c_str(), nullptr, nullptr), 0);
    EXPECT_STRNE(bb_last_error(), "");

    // A null path inside the batch is a caller bug, not a recoverable file.
    const char* nullPaths[] = {nullptr};
    EXPECT_LT(bb_recover_files(session, nullPaths, 1, tmp.destDir.c_str(), nullptr, nullptr), 0);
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

    const char* paths[] = {cap.testPath.c_str()};
    ASSERT_EQ(recoverWithRetry(session, paths, 1, tmp.destDir.c_str(), latchCb, &latch, 15000), 0)
        << bb_last_error();
    ASSERT_TRUE(waitFor(latch.entered, 15000)) << "recovery worker never reached its callback";

    EXPECT_LT(bb_recover_files(session, paths, 1, tmp.destDir.c_str(), nullptr, nullptr), 0);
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

    const char* paths[] = {cap.testPath.c_str()};
    ASSERT_EQ(recoverWithRetry(session, paths, 1, tmp.destDir.c_str(), latchCb, &jp, 15000), 0)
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
