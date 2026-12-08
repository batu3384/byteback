// Contract tests for the plain-C facade (byteback_api.h) scan lifecycle and
// drive enumeration. Fixture pattern mirrors test_scan_coordinator.cpp: the
// programmatic volume fixtures are written to a temp image file because the
// facade addresses sources by path/id, never by in-memory reader.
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

// Shared callback state. alive flips false only after bb_scan_destroy has
// returned; a callback that still fires afterwards proves the join contract
// is broken.
struct ScanProbe {
    std::atomic<bool> alive{true};
    std::atomic<bool> callbackAfterDestroy{false};
    std::atomic<uint64_t> progressCalls{0};
    std::atomic<uint64_t> resultCalls{0};
    std::atomic<uint64_t> filesSeen{0};
    std::atomic<uint64_t> lastScanned{0};
    std::atomic<uint64_t> lastTotal{0};
    std::atomic<uint32_t> lastFilesFound{0};
    std::atomic<bool> completed{false};
    std::atomic<bool> sawTestTxt{false};
    std::atomic<bool> sawPng{false};
    std::atomic<bool> unterminatedString{false};

    void note() {
        if (!alive.load(std::memory_order_acquire))
            callbackAfterDestroy.store(true, std::memory_order_release);
    }
};

void probeProgress(const bb_scan_progress* p, void* user) {
    auto* s = static_cast<ScanProbe*>(user);
    s->note();
    if (!p) return;
    s->progressCalls.fetch_add(1, std::memory_order_relaxed);
    s->lastScanned.store(p->bytes_scanned, std::memory_order_relaxed);
    s->lastTotal.store(p->bytes_total, std::memory_order_relaxed);
    s->lastFilesFound.store(p->files_found, std::memory_order_relaxed);
    if (p->bytes_total > 0 && p->bytes_scanned >= p->bytes_total)
        s->completed.store(true, std::memory_order_release);
}

void probeResults(const bb_file_entry* batch, uint32_t count, void* user) {
    auto* s = static_cast<ScanProbe*>(user);
    s->note();
    if (!batch) return;
    s->resultCalls.fetch_add(1, std::memory_order_relaxed);
    for (uint32_t i = 0; i < count; ++i) {
        s->filesSeen.fetch_add(1, std::memory_order_relaxed);
        // String contract: fixed arrays always NUL-terminated.
        if (std::memchr(batch[i].path, '\0', sizeof(batch[i].path)) == nullptr ||
            std::memchr(batch[i].name, '\0', sizeof(batch[i].name)) == nullptr)
            s->unterminatedString.store(true, std::memory_order_release);
        if (std::strstr(batch[i].name, "TEST") != nullptr)
            s->sawTestTxt.store(true, std::memory_order_release);
        if (std::strstr(batch[i].name, ".png") != nullptr ||
            std::strstr(batch[i].path, ".png") != nullptr)
            s->sawPng.store(true, std::memory_order_release);
    }
}

bool waitFor(const std::atomic<bool>& flag, int timeoutMs) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    while (!flag.load(std::memory_order_acquire) && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    return flag.load(std::memory_order_acquire);
}

struct ApiScanTemp {
    std::string imagePath;
    std::string dbPath;
    explicit ApiScanTemp(const std::string& stem) {
        dbPath = bytebackTestTemp(stem, ".db").string();
        removeDb(dbPath);
    }
    ~ApiScanTemp() {
        if (!imagePath.empty()) std::filesystem::remove(imagePath);
        removeDb(dbPath);
    }
};

} // namespace

TEST(ApiScan, CreateStartProgressDestroy) {
    ApiScanTemp tmp("byteback_api_scan_basic");
    auto fatVol = byteback::testfix::buildFat16Volume();
    auto disk = byteback::testfix::buildMbrDiskWithFatPartition(fatVol, 2048);
    tmp.imagePath = writeImage(disk, "byteback_api_scan_basic");

    ScanProbe probe;
    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 0;
    opts.db_path = tmp.dbPath.c_str();

    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ASSERT_EQ(bb_scan_start(session, probeProgress, probeResults, &probe), 0) << bb_last_error();

    EXPECT_TRUE(waitFor(probe.completed, 15000)) << "quick scan of small fixture never completed";

    // Scan already finished: cancel may legitimately error — the contract
    // under test is destroy, not this return value.
    bb_scan_cancel(session);
    bb_scan_destroy(session);

    // Result assertions happen after destroy: the engine's completion
    // progress tick precedes the final result-batch flush inside onFinished,
    // so mid-scan observation races the batcher. After destroy returns, the
    // join guarantees every batch was delivered.
    EXPECT_GE(probe.progressCalls.load(), 1u);
    EXPECT_TRUE(probe.sawTestTxt.load()) << "TEST.TXT not surfaced through bb_result_cb";
    EXPECT_GT(probe.lastTotal.load(), 0u);
    EXPECT_FALSE(probe.unterminatedString.load());

    probe.alive.store(false, std::memory_order_release);
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    EXPECT_FALSE(probe.callbackAfterDestroy.load())
        << "callback fired after bb_scan_destroy returned";
}

TEST(ApiScan, PauseResumeDeepScanCompletes) {
    ApiScanTemp tmp("byteback_api_scan_pause");
    auto fatVol = byteback::testfix::buildFat16Volume();
    auto disk = byteback::testfix::buildMbrDiskWithFatPartition(fatVol, 2048);
    // A PNG in unallocated clusters inside the FAT volume gives the deep
    // scan's carve phase something to find after resume.
    const auto png = byteback::testfix::buildMinimalValidPng();
    const size_t pngOff = (2048 + 3000) * size_t{512};
    ASSERT_LT(pngOff + png.size(), disk.size());
    std::memcpy(disk.data() + pngOff, png.data(), png.size());
    tmp.imagePath = writeImage(disk, "byteback_api_scan_pause");

    ScanProbe probe;
    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 1;
    opts.db_path = tmp.dbPath.c_str();

    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ASSERT_EQ(bb_scan_start(session, probeProgress, probeResults, &probe), 0) << bb_last_error();

    // Pause lands while the scan is provably in flight (it cannot finish even
    // this small image within the microseconds since start returned); resume
    // blocks until the checkpoint-stop completes, then continues the scan.
    ASSERT_EQ(bb_scan_pause(session), 0) << bb_last_error();
    ASSERT_EQ(bb_scan_resume(session), 0) << bb_last_error();

    EXPECT_TRUE(waitFor(probe.completed, 30000)) << "resumed deep scan never completed";

    bb_scan_destroy(session);

    // Assertions after destroy — see CreateStartProgressDestroy for the
    // ordering rationale.
    EXPECT_TRUE(probe.sawTestTxt.load()) << "metadata results lost across pause/resume";
    EXPECT_TRUE(probe.sawPng.load()) << "carved PNG not found after resume";

    probe.alive.store(false, std::memory_order_release);
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    EXPECT_FALSE(probe.callbackAfterDestroy.load());
}

TEST(ApiScan, ListDrivesReturnsWithoutCrash) {
    struct DriveProbe {
        std::atomic<int> calls{0};
        std::atomic<bool> badString{false};
        std::atomic<bool> wrongThread{false};
        std::thread::id caller{};
    } probe;
    probe.caller = std::this_thread::get_id();

    const auto cb = [](const bb_drive_info* d, void* user) {
        auto* p = static_cast<DriveProbe*>(user);
        p->calls.fetch_add(1, std::memory_order_relaxed);
        if (!d) return;
        if (std::memchr(d->id, '\0', sizeof(d->id)) == nullptr ||
            std::memchr(d->label, '\0', sizeof(d->label)) == nullptr)
            p->badString.store(true, std::memory_order_release);
        // Contract: the callback fires on an engine worker thread, never on
        // the caller's thread.
        if (std::this_thread::get_id() == p->caller)
            p->wrongThread.store(true, std::memory_order_release);
    };

    const int count = bb_list_drives(cb, &probe);
    EXPECT_GE(count, 0); // POSIX degrades to an empty list; must not crash
    EXPECT_EQ(count, probe.calls.load());
    EXPECT_FALSE(probe.badString.load());
    if (count > 0) EXPECT_FALSE(probe.wrongThread.load());
}

TEST(ApiScan, DoubleDestroySafe) {
    // Documented contract: bb_scan_destroy(NULL) is a no-op; destroying the
    // same non-null handle twice is undefined (plain C handle discipline).
    bb_scan_destroy(nullptr);

    ApiScanTemp tmp("byteback_api_scan_dd");
    bb_scan_options opts{};
    opts.source_id = "nonexistent-source.img";
    opts.deep = 0;
    opts.db_path = tmp.dbPath.c_str();
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    bb_scan_destroy(session); // never started: must still tear down cleanly
    SUCCEED();
}

TEST(ApiScan, InvalidOptionsRejected) {
    EXPECT_EQ(bb_scan_create(nullptr), nullptr);
    const char* err = bb_last_error();
    ASSERT_NE(err, nullptr);
    EXPECT_STRNE(err, "");

    ApiScanTemp tmp("byteback_api_scan_invalid");

    bb_scan_options opts{};
    opts.source_id = nullptr;
    opts.db_path = tmp.dbPath.c_str();
    EXPECT_EQ(bb_scan_create(&opts), nullptr);
    EXPECT_STRNE(bb_last_error(), "");

    bb_scan_options opts2{};
    opts2.source_id = "x.img";
    opts2.db_path = nullptr;
    EXPECT_EQ(bb_scan_create(&opts2), nullptr);
    EXPECT_STRNE(bb_last_error(), "");
}
