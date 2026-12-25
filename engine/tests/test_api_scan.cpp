// Contract tests for the plain-C facade (byteback_api.h) scan lifecycle and
// drive enumeration. Fixture pattern mirrors test_scan_coordinator.cpp: the
// programmatic volume fixtures are written to a temp image file because the
// facade addresses sources by path/id, never by in-memory reader.
#include "byteback_api.h"
#include "io/simd_scan.h"
#include "fixtures/volume_fixtures.h"
#include "apfs_fv2_fixture.h"
#include "test_temp_path.h"

// White-box access to the facade's string marshalling: the truncation
// contract is impossible to drive black-box (a fixture filename would have
// to land exactly on the 256/1024-byte boundary in multi-byte UTF-8).
#include "../src/api/api_common.h"
// White-box access to source classification: a physical-drive scan cannot
// be fixture-generated unprivileged, so the classifier is probed directly.
#include "../src/api/api_session.h"
// Chain verification pin: two writers on one physical log fork the hash
// chain, which is only machine-checkable through VerifyAuditChainFile.
#include "forensic/audit_logger.h"
#include "fs/luks.h"
#include "fs/veracrypt.h"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <thread>
// Progress handler for the retry-branch test (sqlite3_progress_handler).
#include "sqlite3.h"

#include <gtest/gtest.h>
#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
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
    std::filesystem::remove(dbPath + ".audit.log");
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
    std::atomic<bool> zeroFileId{false};
    std::atomic<int> terminalEvent{0};   // bb_scan_event_kind of first terminal event
    std::atomic<bool> resultsPendingAtTerminal{false};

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
        if (batch[i].file_id == 0)
            s->zeroFileId.store(true, std::memory_order_release);
        if (std::strstr(batch[i].name, "TEST") != nullptr)
            s->sawTestTxt.store(true, std::memory_order_release);
        if (std::strstr(batch[i].name, ".png") != nullptr ||
            std::strstr(batch[i].path, ".png") != nullptr)
            s->sawPng.store(true, std::memory_order_release);
    }
}

void probeEvents(bb_scan_event_kind kind, const char* /*error*/, void* user) {
    auto* s = static_cast<ScanProbe*>(user);
    s->note();
    if (kind == BB_SCAN_EVENT_COMPLETED || kind == BB_SCAN_EVENT_STOPPED ||
        kind == BB_SCAN_EVENT_FAILED) {
        // I3: the terminal event is the scan-end signal, and every result
        // batch must already have landed when it fires.
        s->terminalEvent.store(static_cast<int>(kind), std::memory_order_release);
        if (!s->sawTestTxt.load(std::memory_order_acquire))
            s->resultsPendingAtTerminal.store(true, std::memory_order_release);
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

std::string writeFatTestDisk(const std::string& stem) {
    auto fatVol = byteback::testfix::buildFat16Volume();
    auto disk = byteback::testfix::buildMbrDiskWithFatPartition(fatVol, 2048);
    return writeImage(disk, stem);
}

struct LifecycleProbe {
    std::atomic<bool> firstProgressEntered{false};
    std::atomic<bool> firstProgressRelease{false};
    std::atomic<bool> firstProgressUsed{false};
    std::atomic<bool> resumeProgressArmed{false};
    std::atomic<bool> resumeProgressEntered{false};
    std::atomic<bool> resumeProgressRelease{false};
    std::atomic<bool> resumeProgressUsed{false};
    std::mutex eventMu;
    std::vector<bb_scan_event_kind> eventOrder;
    std::atomic<int> terminalCount{0};
    std::atomic<int> stoppedCount{0};
    std::atomic<int> completedCount{0};
    std::atomic<int> failedCount{0};
};

void lifecycleProbeProgress(const bb_scan_progress*, void* user) {
    auto* x = static_cast<LifecycleProbe*>(user);
    if (!x->firstProgressUsed.exchange(true, std::memory_order_acq_rel)) {
        x->firstProgressEntered.store(true, std::memory_order_release);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (!x->firstProgressRelease.load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        return;
    }
    if (x->resumeProgressArmed.load(std::memory_order_acquire) &&
        !x->resumeProgressUsed.exchange(true, std::memory_order_acq_rel)) {
        x->resumeProgressEntered.store(true, std::memory_order_release);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (!x->resumeProgressRelease.load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    }
}

void lifecycleProbeEvents(bb_scan_event_kind kind, const char*, void* user) {
    auto* x = static_cast<LifecycleProbe*>(user);
    {
        std::lock_guard<std::mutex> lock(x->eventMu);
        x->eventOrder.push_back(kind);
    }
    if (kind == BB_SCAN_EVENT_COMPLETED || kind == BB_SCAN_EVENT_STOPPED ||
        kind == BB_SCAN_EVENT_FAILED) {
        x->terminalCount.fetch_add(1, std::memory_order_relaxed);
        if (kind == BB_SCAN_EVENT_COMPLETED) x->completedCount.fetch_add(1, std::memory_order_relaxed);
        if (kind == BB_SCAN_EVENT_STOPPED) x->stoppedCount.fetch_add(1, std::memory_order_relaxed);
        if (kind == BB_SCAN_EVENT_FAILED) x->failedCount.fetch_add(1, std::memory_order_relaxed);
    }
}

bool waitForCounterAtLeast(const std::atomic<int>& counter, int wanted, int timeoutMs) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    while (counter.load(std::memory_order_acquire) < wanted &&
           std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return counter.load(std::memory_order_acquire) >= wanted;
}

bool waitForSessionState(bb_scan_session* session, int state, int timeoutMs) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    while (session->state.load(std::memory_order_acquire) != state &&
           std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return session->state.load(std::memory_order_acquire) == state;
}

// Pause a deep scan deterministically: the worker is latched inside its first
// progress tick while pause lands, so the checkpoint-stop is always mid-scan
// and the session reaches a genuinely resumable StatePaused.
bb_scan_session* createPausedDeepScan(const std::string& imagePath, const std::string& dbPath,
                                      LifecycleProbe& probe) {
    bb_scan_options opts{};
    opts.source_id = imagePath.c_str();
    opts.deep = 1;
    opts.db_path = dbPath.c_str();
    bb_scan_session* session = bb_scan_create(&opts);
    if (!session) return nullptr;
    if (bb_scan_start(session, lifecycleProbeProgress, nullptr, lifecycleProbeEvents, &probe) != 0) {
        bb_scan_destroy(session);
        return nullptr;
    }
    if (!waitFor(probe.firstProgressEntered, 15000)) {
        bb_scan_destroy(session);
        return nullptr;
    }
    if (bb_scan_pause(session) != 0) {
        probe.firstProgressRelease.store(true, std::memory_order_release);
        bb_scan_destroy(session);
        return nullptr;
    }
    probe.firstProgressRelease.store(true, std::memory_order_release);
    if (!waitForSessionState(session, bb_scan_session::StatePaused, 15000)) {
        bb_scan_destroy(session);
        return nullptr;
    }
    return session;
}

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
    ASSERT_EQ(bb_scan_start(session, probeProgress, probeResults, probeEvents, &probe), 0) << bb_last_error();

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
    // C2-id: every streamed entry carries its stable scan-row id.
    EXPECT_FALSE(probe.zeroFileId.load()) << "entry streamed with file_id 0";
    // I1/I3: the terminal event arrived, after the final result batch.
    EXPECT_EQ(probe.terminalEvent.load(), static_cast<int>(BB_SCAN_EVENT_COMPLETED))
        << "terminal scan event never fired";
    EXPECT_FALSE(probe.resultsPendingAtTerminal.load())
        << "terminal event fired before the final result batch";

    probe.alive.store(false, std::memory_order_release);
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    EXPECT_FALSE(probe.callbackAfterDestroy.load())
        << "callback fired after bb_scan_destroy returned";
}

TEST(ApiScan, DestroyJoinsActiveScanCallbacks) {
    // I7/minor-2: the callback-after-destroy invariant, proven against an
    // ACTIVE scan. The scan thread is latched inside its own progress
    // callback when destroy is entered, so destroy must block until that
    // callback returns — the join is deterministic, not a race the test
    // hopes to win. The releaser guarantees the latch opens even under a
    // broken implementation, so a regression deadlocks the test instead of
    // passing silently.
    ApiScanTemp tmp("byteback_api_scan_join");
    auto fatVol = byteback::testfix::buildFat16Volume();
    auto disk = byteback::testfix::buildMbrDiskWithFatPartition(fatVol, 2048);
    tmp.imagePath = writeImage(disk, "byteback_api_scan_join");

    struct JoinProbe {
        ScanProbe probe;
        std::atomic<bool> entered{false};
        std::atomic<bool> release{false};
    } jp;
    const auto latchProgress = [](const bb_scan_progress* p, void* user) {
        auto* x = static_cast<JoinProbe*>(user);
        probeProgress(p, &x->probe);
        x->entered.store(true, std::memory_order_release);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (!x->release.load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
    };

    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 0;
    opts.db_path = tmp.dbPath.c_str();
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ASSERT_EQ(bb_scan_start(session, latchProgress, probeResults, nullptr, &jp), 0)
        << bb_last_error();
    ASSERT_TRUE(waitFor(jp.entered, 15000)) << "scan never entered its progress callback";

    std::thread releaser([&jp] {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        jp.release.store(true, std::memory_order_release);
    });
    bb_scan_destroy(session); // must block until the latched callback returns
    releaser.join();

    jp.probe.alive.store(false, std::memory_order_release);
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    EXPECT_FALSE(jp.probe.callbackAfterDestroy.load())
        << "callback fired after bb_scan_destroy returned on an active scan";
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

    // Paused(4) requires a mid-scan stop (0 < scanned < total — bridge
    // flushScanToDb semantics), so pausing at a random wall-clock moment is
    // not a valid test: the stop can land before the first progress tick.
    // The latch freezes the scan thread inside the first progress callback —
    // engine construction guarantees that tick is mid-scan — while pause
    // lands, making the checkpoint-stop deterministic.
    struct PauseProbe {
        ScanProbe probe;
        std::atomic<bool> latchEntered{false};
        std::atomic<bool> latchRelease{false};
        std::atomic<bool> latchUsed{false};
    } pp;
    const auto latchProgress = [](const bb_scan_progress* p, void* user) {
        auto* x = static_cast<PauseProbe*>(user);
        probeProgress(p, &x->probe);
        if (!x->latchUsed.exchange(true, std::memory_order_acq_rel)) {
            x->latchEntered.store(true, std::memory_order_release);
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
            while (!x->latchRelease.load(std::memory_order_acquire) &&
                   std::chrono::steady_clock::now() < deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    };

    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 1;
    opts.db_path = tmp.dbPath.c_str();

    const auto resultsCb = [](const bb_file_entry* b, uint32_t c, void* user) {
        probeResults(b, c, &static_cast<PauseProbe*>(user)->probe);
    };

    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ASSERT_EQ(bb_scan_start(session, latchProgress, resultsCb, nullptr, &pp), 0) << bb_last_error();

    ASSERT_TRUE(waitFor(pp.latchEntered, 15000))
        << "scan never reached its first progress tick";
    ASSERT_EQ(bb_scan_pause(session), 0) << bb_last_error();
    pp.latchRelease.store(true, std::memory_order_release);
    // resume joins the checkpoint-stopping thread; scanFinished inside that
    // join must land paused(4) because the scan is provably mid-scan.
    ASSERT_EQ(bb_scan_resume(session), 0) << bb_last_error();

    EXPECT_TRUE(waitFor(pp.probe.completed, 30000)) << "resumed deep scan never completed";

    bb_scan_destroy(session);

    // Assertions after destroy — see CreateStartProgressDestroy for the
    // ordering rationale.
    EXPECT_TRUE(pp.probe.sawTestTxt.load()) << "metadata results lost across pause/resume";
    EXPECT_TRUE(pp.probe.sawPng.load()) << "carved PNG not found after resume";

    pp.probe.alive.store(false, std::memory_order_release);
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    EXPECT_FALSE(pp.probe.callbackAfterDestroy.load());
}

TEST(ApiScan, CancelDuringPausedEventUsesPausedState) {
    ApiScanTemp tmp("byteback_api_scan_pause_cancel_race");
    auto fatVol = byteback::testfix::buildFat16Volume();
    auto disk = byteback::testfix::buildMbrDiskWithFatPartition(fatVol, 2048);
    tmp.imagePath = writeImage(disk, "byteback_api_scan_pause_cancel_race");

    // Same deterministic mid-scan pause shape as PauseResumeDeepScanCompletes:
    // the first progress callback is latched while pause lands. The PAUSED
    // event callback is then latched too, so cancel provably enters the facade
    // while the paused event is still in flight. Cancel does not run inside
    // the callback; it runs on this independent test thread, as a UI thread
    // reacting to the queued PAUSED state would.
    struct RaceProbe {
        std::atomic<bool> progressLatchEntered{false};
        std::atomic<bool> progressLatchRelease{false};
        std::atomic<bool> progressLatchUsed{false};
        std::atomic<bool> pausedEventEntered{false};
        std::atomic<bool> pausedEventRelease{false};
        std::atomic<bool> pausedEventUsed{false};
        std::atomic<int> stoppedCount{0};
        std::mutex eventMu;
        std::vector<bb_scan_event_kind> eventOrder;
        std::atomic<int> activeEvents{0};
        std::atomic<int> maxActiveEvents{0};
    } probe;

    const auto progressCb = [](const bb_scan_progress*, void* user) {
        auto* x = static_cast<RaceProbe*>(user);
        if (!x->progressLatchUsed.exchange(true, std::memory_order_acq_rel)) {
            x->progressLatchEntered.store(true, std::memory_order_release);
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
            while (!x->progressLatchRelease.load(std::memory_order_acquire) &&
                   std::chrono::steady_clock::now() < deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    };
    const auto eventCb = [](bb_scan_event_kind kind, const char*, void* user) {
        auto* x = static_cast<RaceProbe*>(user);
        const int active = x->activeEvents.fetch_add(1, std::memory_order_acq_rel) + 1;
        int observed = x->maxActiveEvents.load(std::memory_order_acquire);
        while (observed < active &&
               !x->maxActiveEvents.compare_exchange_weak(observed, active,
                                                         std::memory_order_acq_rel)) {
        }
        {
            std::lock_guard<std::mutex> lock(x->eventMu);
            x->eventOrder.push_back(kind);
        }
        if (kind == BB_SCAN_EVENT_PAUSED &&
            !x->pausedEventUsed.exchange(true, std::memory_order_acq_rel)) {
            x->pausedEventEntered.store(true, std::memory_order_release);
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
            while (!x->pausedEventRelease.load(std::memory_order_acquire) &&
                   std::chrono::steady_clock::now() < deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        if (kind == BB_SCAN_EVENT_STOPPED)
            x->stoppedCount.fetch_add(1, std::memory_order_relaxed);
        x->activeEvents.fetch_sub(1, std::memory_order_acq_rel);
    };

    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 1;
    opts.db_path = tmp.dbPath.c_str();
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ASSERT_EQ(bb_scan_start(session, progressCb, nullptr, eventCb, &probe), 0) << bb_last_error();

    ASSERT_TRUE(waitFor(probe.progressLatchEntered, 15000))
        << "scan never reached its first progress tick";
    ASSERT_EQ(bb_scan_pause(session), 0) << bb_last_error();
    probe.progressLatchRelease.store(true, std::memory_order_release);

    const bool pausedEventArrived = waitFor(probe.pausedEventEntered, 15000);
    if (pausedEventArrived) {
        EXPECT_EQ(bb_scan_cancel(session), 0) << bb_last_error();
    }
    probe.pausedEventRelease.store(true, std::memory_order_release);
    bb_scan_destroy(session);

    ASSERT_TRUE(pausedEventArrived) << "checkpoint stop never emitted PAUSED";
    EXPECT_EQ(probe.stoppedCount.load(), 1)
        << "cancel racing PAUSED delivery was treated as a running-scan stop and lost";
    ASSERT_EQ(probe.eventOrder.size(), 2u);
    EXPECT_EQ(probe.eventOrder[0], BB_SCAN_EVENT_PAUSED);
    EXPECT_EQ(probe.eventOrder[1], BB_SCAN_EVENT_STOPPED);
    EXPECT_EQ(probe.maxActiveEvents.load(), 1)
        << "PAUSED and terminal STOPPED callback executions overlapped";

    // The worker conversion path (cancel observed during pause finalization)
    // closes the scan row as stopped(2) after paused(4) was already chained:
    // the terminal transition must be represented in the forensic chain.
    std::ifstream logIn(tmp.dbPath + ".audit.log", std::ios::binary);
    const std::string log((std::istreambuf_iterator<char>(logIn)),
                          std::istreambuf_iterator<char>());
    EXPECT_NE(log.find("SCAN_CANCEL | scanId="), std::string::npos) << log;
    EXPECT_NE(log.find("status=2"), std::string::npos) << log;
    const auto verify = forensic::VerifyAuditChainFile(tmp.dbPath + ".audit.log");
    EXPECT_TRUE(verify.ok) << "chain broken at line " << verify.brokenAt << ": " << verify.detail;
}

TEST(ApiScan, CancelDuringResumeCommitCannotResurrect) {
    ApiScanTemp tmp("byteback_api_scan_resume_cancel_race");
    auto fatVol = byteback::testfix::buildFat16Volume();
    auto disk = byteback::testfix::buildMbrDiskWithFatPartition(fatVol, 2048);
    tmp.imagePath = writeImage(disk, "byteback_api_scan_resume_cancel_race");

    // Same deterministic mid-scan pause shape as PauseResumeDeepScanCompletes:
    // the first progress callback is latched while pause lands, so the scan
    // provably checkpoint-stops mid-scan and reaches a genuine paused state.
    // The resume commit gate (bb_scan_session::testResumeCommitGate) then
    // freezes the resume thread inside its serialized commit window while a
    // cancel thread arrives. With end-to-end lifecycle serialization cancel
    // cannot interleave inside that window: it must remain blocked until the
    // resume commits, then cancel the new leg. The dead-scan invariant is
    // still pinned — no interleaving may drop the cancel or allow the scan
    // to run through completion uncancelled.
    struct ResumeProbe {
        std::atomic<bool> progressLatchEntered{false};
        std::atomic<bool> progressLatchRelease{false};
        std::atomic<bool> progressLatchUsed{false};
        std::atomic<bool> resumedProgressArmed{false};
        std::atomic<bool> resumedProgressRelease{false};
        std::atomic<bool> resumedProgressUsed{false};
        std::mutex eventMu;
        std::vector<bb_scan_event_kind> eventOrder;
        std::atomic<int> activeEvents{0};
        std::atomic<int> maxActiveEvents{0};
    } probe;

    const auto progressCb = [](const bb_scan_progress*, void* user) {
        auto* x = static_cast<ResumeProbe*>(user);
        if (!x->progressLatchUsed.exchange(true, std::memory_order_acq_rel)) {
            x->progressLatchEntered.store(true, std::memory_order_release);
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
            while (!x->progressLatchRelease.load(std::memory_order_acquire) &&
                   std::chrono::steady_clock::now() < deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            return;
        }
        if (x->resumedProgressArmed.load(std::memory_order_acquire) &&
            !x->resumedProgressUsed.exchange(true, std::memory_order_acq_rel)) {
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
            while (!x->resumedProgressRelease.load(std::memory_order_acquire) &&
                   std::chrono::steady_clock::now() < deadline)
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
    };
    const auto eventCb = [](bb_scan_event_kind kind, const char*, void* user) {
        auto* x = static_cast<ResumeProbe*>(user);
        const int active = x->activeEvents.fetch_add(1, std::memory_order_acq_rel) + 1;
        int observed = x->maxActiveEvents.load(std::memory_order_acquire);
        while (observed < active &&
               !x->maxActiveEvents.compare_exchange_weak(observed, active,
                                                         std::memory_order_acq_rel)) {
        }
        {
            std::lock_guard<std::mutex> lock(x->eventMu);
            x->eventOrder.push_back(kind);
        }
        x->activeEvents.fetch_sub(1, std::memory_order_acq_rel);
    };

    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 1;
    opts.db_path = tmp.dbPath.c_str();
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ASSERT_EQ(bb_scan_start(session, progressCb, nullptr, eventCb, &probe), 0) << bb_last_error();

    ASSERT_TRUE(waitFor(probe.progressLatchEntered, 15000))
        << "scan never reached its first progress tick";
    ASSERT_EQ(bb_scan_pause(session), 0) << bb_last_error();
    probe.progressLatchRelease.store(true, std::memory_order_release);

    // Wait for the fully finalized paused state: StatePaused publishes only
    // after the PAUSED emission returns, so observing it proves the scan is
    // genuinely paused and its worker is done.
    {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (session->state.load() != bb_scan_session::StatePaused &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        ASSERT_EQ(session->state.load(), static_cast<int>(bb_scan_session::StatePaused))
            << "checkpoint stop never finalized into StatePaused";
    }

    // Arm the commit gate and the resumed-leg progress latch, then resume on
    // its own thread. The gate holds the whole serialized resume operation in
    // its commit window. The latch keeps the new leg mid-scan after commit so
    // the blocked cancel cannot be linearized too late to take effect.
    probe.resumedProgressArmed.store(true, std::memory_order_release);
    session->testResumeCommitGate.store(1, std::memory_order_release);
    std::atomic<int> resumeResult{-99};
    std::thread resumer([&] {
        resumeResult.store(bb_scan_resume(session), std::memory_order_release);
    });
    {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (session->testResumeCommitGate.load(std::memory_order_acquire) != 2 &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        ASSERT_EQ(session->testResumeCommitGate.load(std::memory_order_acquire), 2)
            << "resume never entered its commit window";
    }

    // Cancel arrives while resume is frozen in its commit window. End-to-end
    // serialization means this thread cannot linearize inside the window: it
    // remains queued behind the resume operation instead of converting the
    // paused scan underneath it.
    std::atomic<int> cancelResult{-99};
    std::atomic<bool> cancelDone{false};
    std::thread canceller([&] {
        cancelResult.store(bb_scan_cancel(session), std::memory_order_release);
        cancelDone.store(true, std::memory_order_release);
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    EXPECT_FALSE(cancelDone.load(std::memory_order_acquire))
        << "cancel interleaved inside the serialized resume operation";

    session->testResumeCommitGate.store(3, std::memory_order_release);
    const bool cancelLinearized = waitFor(cancelDone, 5000);
    probe.resumedProgressRelease.store(true, std::memory_order_release);
    resumer.join();
    canceller.join();
    bb_scan_destroy(session);

    EXPECT_TRUE(cancelLinearized) << "cancel remained stuck behind resume";
    EXPECT_EQ(cancelResult.load(), 0);
    EXPECT_EQ(resumeResult.load(), 0)
        << "the first lifecycle operation in the serialization order must commit";
    ASSERT_FALSE(probe.eventOrder.empty());
    EXPECT_EQ(probe.eventOrder.front(), BB_SCAN_EVENT_PAUSED);
    int terminalCount = 0;
    int stoppedCount = 0;
    bool terminalSeen = false;
    bool nonTerminalAfterTerminal = false;
    for (const bb_scan_event_kind kind : probe.eventOrder) {
        const bool terminal = kind == BB_SCAN_EVENT_COMPLETED ||
                              kind == BB_SCAN_EVENT_STOPPED ||
                              kind == BB_SCAN_EVENT_FAILED;
        if (terminalSeen && !terminal) nonTerminalAfterTerminal = true;
        if (terminal) {
            terminalSeen = true;
            ++terminalCount;
            if (kind == BB_SCAN_EVENT_STOPPED) ++stoppedCount;
        }
    }
    EXPECT_EQ(terminalCount, 1) << "double terminal event in cancel-after-resume ordering";
    EXPECT_EQ(stoppedCount, 1) << "cancel after resume commit was lost";
    EXPECT_FALSE(nonTerminalAfterTerminal)
        << "a non-terminal event followed STOPPED";
    EXPECT_EQ(probe.maxActiveEvents.load(), 1)
        << "lifecycle callback executions overlapped";

    // The new leg closes stopped(2): the terminal transition is represented
    // in the scan db's hash chain even when cancel linearizes after resume.
    std::ifstream logIn(tmp.dbPath + ".audit.log", std::ios::binary);
    const std::string log((std::istreambuf_iterator<char>(logIn)),
                          std::istreambuf_iterator<char>());
    EXPECT_NE(log.find("SCAN_END | scanId="), std::string::npos) << log;
    EXPECT_NE(log.find("status=2"), std::string::npos) << log;
    const auto verify = forensic::VerifyAuditChainFile(tmp.dbPath + ".audit.log");
    EXPECT_TRUE(verify.ok) << "chain broken at line " << verify.brokenAt << ": " << verify.detail;
}

TEST(ApiScan, ConcurrentLifecycleHammer) {
    // Resume-vs-resume: the first caller is frozen after entry validation and
    // before the old-leg join. In an unserialized implementation the second
    // caller can pass it, start the winning leg, and the first caller then
    // executes its stale stopScan against that leg. The progress latch keeps
    // the winning leg mid-scan so that stale stop is observable as STOPPED.
    {
        ApiScanTemp tmp("byteback_api_scan_hammer_rr");
        tmp.imagePath = writeFatTestDisk("byteback_api_scan_hammer_rr");
        LifecycleProbe probe;
        bb_scan_session* session = createPausedDeepScan(tmp.imagePath, tmp.dbPath, probe);
        ASSERT_NE(session, nullptr) << bb_last_error();
        probe.resumeProgressArmed.store(true, std::memory_order_release);

        std::atomic<int> preJoinCalls{0};
        std::atomic<int> postStartCalls{0};
        std::atomic<bool> firstGateEntered{false};
        std::atomic<bool> releaseFirstGate{false};
        session->testResumeHook = [&](int phase) {
            if (phase == 1) {
                const int n = preJoinCalls.fetch_add(1, std::memory_order_acq_rel) + 1;
                if (n == 1) {
                    firstGateEntered.store(true, std::memory_order_release);
                    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
                    while (!releaseFirstGate.load(std::memory_order_acquire) &&
                           std::chrono::steady_clock::now() < deadline) {
                        std::this_thread::sleep_for(std::chrono::milliseconds(1));
                    }
                }
            } else if (phase == 2) {
                postStartCalls.fetch_add(1, std::memory_order_acq_rel);
            }
        };

        std::atomic<int> resultA{-99};
        std::atomic<int> resultB{-99};
        std::thread resumeA([&] { resultA.store(bb_scan_resume(session), std::memory_order_release); });
        if (!waitFor(firstGateEntered, 15000)) {
            releaseFirstGate.store(true, std::memory_order_release);
            resumeA.join();
            bb_scan_destroy(session);
            ASSERT_TRUE(false) << "first resume never reached the pre-join gate";
        }
        std::thread resumeB([&] { resultB.store(bb_scan_resume(session), std::memory_order_release); });

        // A serialized implementation cannot let resume B reach the pre-join
        // hook while A holds the lifecycle operation. Fifty milliseconds of
        // quiescence is the negative serialization witness. An unserialized
        // implementation reaches the hook quickly; then wait for B's winning
        // leg to spawn before releasing A, making the stale-stop shape exact.
        if (waitForCounterAtLeast(preJoinCalls, 2, 50)) {
            EXPECT_TRUE(waitForCounterAtLeast(postStartCalls, 1, 2000))
                << "unserialized second resume never started the winning leg";
        }
        releaseFirstGate.store(true, std::memory_order_release);

        // In the broken shape A is now stuck joining the progress-latched new
        // leg after issuing the stale stop. Give both facade calls a short
        // window to linearize, then unlatch the scan so the join can finish.
        const auto callDeadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(50);
        while ((resultA.load(std::memory_order_acquire) == -99 ||
                resultB.load(std::memory_order_acquire) == -99) &&
               std::chrono::steady_clock::now() < callDeadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        probe.resumeProgressRelease.store(true, std::memory_order_release);
        resumeA.join();
        resumeB.join();
        // Destroy joins and therefore stops any still-active leg. Wait for the
        // legitimate terminal event first so teardown can never masquerade as
        // a lifecycle-race STOPPED in this oracle.
        EXPECT_TRUE(waitForCounterAtLeast(probe.terminalCount, 1, 15000))
            << "winning resumed leg never reached a terminal event";
        bb_scan_destroy(session);

        const int successes = (resultA.load() == 0 ? 1 : 0) + (resultB.load() == 0 ? 1 : 0);
        EXPECT_EQ(successes, 1) << "concurrent resumes did not linearize to one winner";
        EXPECT_EQ(probe.stoppedCount.load(), 0)
            << "stale losing resume checkpoint-stopped the winning leg";
        EXPECT_EQ(probe.failedCount.load(), 0);
        EXPECT_EQ(probe.completedCount.load(), 1)
            << "winning resumed leg did not complete";
        EXPECT_EQ(probe.terminalCount.load(), 1);
    }

    // Resume/resume/cancel storm: whichever resume wins, the concurrent cancel
    // must linearize either before it (no resume succeeds) or after it (the
    // new leg is cancelled). In both orders the scan ends STOPPED exactly
    // once; a resurrected completion or double terminal event is a failure.
    for (int round = 0; round < 3; ++round) {
        const std::string stem = "byteback_api_scan_hammer_rc_" + std::to_string(round);
        ApiScanTemp tmp(stem);
        tmp.imagePath = writeFatTestDisk(stem);
        LifecycleProbe probe;
        bb_scan_session* session = createPausedDeepScan(tmp.imagePath, tmp.dbPath, probe);
        ASSERT_NE(session, nullptr) << bb_last_error();
        probe.resumeProgressArmed.store(true, std::memory_order_release);

        std::atomic<bool> go{false};
        std::atomic<bool> cancelDone{false};
        std::atomic<int> resultA{-99};
        std::atomic<int> resultB{-99};
        std::atomic<int> cancelResult{-99};
        const auto waitGo = [&] {
            while (!go.load(std::memory_order_acquire)) std::this_thread::yield();
        };
        std::thread resumeA([&] {
            waitGo();
            resultA.store(bb_scan_resume(session), std::memory_order_release);
        });
        std::thread resumeB([&] {
            waitGo();
            resultB.store(bb_scan_resume(session), std::memory_order_release);
        });
        std::thread canceller([&] {
            waitGo();
            cancelResult.store(bb_scan_cancel(session), std::memory_order_release);
            cancelDone.store(true, std::memory_order_release);
        });
        go.store(true, std::memory_order_release);

        const bool cancelLinearized = waitFor(cancelDone, 5000);
        probe.resumeProgressRelease.store(true, std::memory_order_release);
        resumeA.join();
        resumeB.join();
        canceller.join();
        bb_scan_destroy(session);

        EXPECT_TRUE(cancelLinearized) << "cancel starved behind concurrent resumes";
        EXPECT_EQ(cancelResult.load(), 0);
        const int successes = (resultA.load() == 0 ? 1 : 0) + (resultB.load() == 0 ? 1 : 0);
        EXPECT_LE(successes, 1) << "two resumes both committed one paused scan";
        EXPECT_EQ(probe.stoppedCount.load(), 1) << "cancel was lost in the resume storm";
        EXPECT_EQ(probe.completedCount.load(), 0) << "cancelled scan resurrected through completion";
        EXPECT_EQ(probe.terminalCount.load(), 1);
    }

    // Pause/cancel storm on an active scan: every ordering is valid at the
    // control-call level, but cancel is terminal intent. The latched first
    // progress tick guarantees that all stop requests land while the worker is
    // mid-scan, so the only legal terminal outcome is one STOPPED event.
    for (int round = 0; round < 3; ++round) {
        const std::string stem = "byteback_api_scan_hammer_pc_" + std::to_string(round);
        ApiScanTemp tmp(stem);
        tmp.imagePath = writeFatTestDisk(stem);
        LifecycleProbe probe;
        bb_scan_options opts{};
        opts.source_id = tmp.imagePath.c_str();
        opts.deep = 1;
        opts.db_path = tmp.dbPath.c_str();
        bb_scan_session* session = bb_scan_create(&opts);
        ASSERT_NE(session, nullptr) << bb_last_error();
        ASSERT_EQ(bb_scan_start(session, lifecycleProbeProgress, nullptr,
                                lifecycleProbeEvents, &probe), 0) << bb_last_error();
        ASSERT_TRUE(waitFor(probe.firstProgressEntered, 15000));

        std::atomic<bool> go{false};
        const auto waitGo = [&] {
            while (!go.load(std::memory_order_acquire)) std::this_thread::yield();
        };
        std::thread pauseA([&] { waitGo(); bb_scan_pause(session); });
        std::thread pauseB([&] { waitGo(); bb_scan_pause(session); });
        std::thread cancelA([&] { waitGo(); bb_scan_cancel(session); });
        std::thread cancelB([&] { waitGo(); bb_scan_cancel(session); });
        go.store(true, std::memory_order_release);
        pauseA.join();
        pauseB.join();
        cancelA.join();
        cancelB.join();
        probe.firstProgressRelease.store(true, std::memory_order_release);
        bb_scan_destroy(session);

        EXPECT_EQ(probe.stoppedCount.load(), 1) << "pause/cancel storm lost the terminal cancel";
        EXPECT_EQ(probe.completedCount.load(), 0) << "cancelled scan completed";
        EXPECT_EQ(probe.terminalCount.load(), 1);
    }
}

TEST(ApiScan, TruncationNeverSplitsUtf8) {
    using byteback::api::copyTruncated;
    char buf[16];

    // ASCII baseline: cap 8 truncates to 7 bytes, NUL-terminated.
    std::memset(buf, 0xFF, sizeof(buf));
    copyTruncated(buf, 8, "abcdefghijklmnopqrst");
    EXPECT_EQ(std::strlen(buf), 7u);
    EXPECT_EQ(std::memcmp(buf, "abcdefg", 8), 0);

    // U+00E9 é = C3 A9 (2 bytes) after 6 ASCII bytes: cap-1 = 7 would cut
    // inside the sequence — the copy backs off to the ASCII boundary.
    std::memset(buf, 0xFF, sizeof(buf));
    copyTruncated(buf, 8, std::string("abcdef\xC3\xA9zzzz", 10));
    EXPECT_EQ(std::strlen(buf), 6u);
    EXPECT_EQ(std::memcmp(buf, "abcdef", 7), 0);

    // Same input, cap-1 = 8: the sequence fits exactly and is kept whole.
    std::memset(buf, 0xFF, sizeof(buf));
    copyTruncated(buf, 9, std::string("abcdef\xC3\xA9zzzz", 10));
    EXPECT_EQ(std::strlen(buf), 8u);
    EXPECT_EQ(std::memcmp(buf, "abcdef\xC3\xA9", 9), 0);

    // U+20AC € = E2 82 AC (3 bytes) after 5 ASCII bytes: cap-1 = 6 or 7
    // both land inside the sequence and must back off to 5.
    for (const std::size_t cap : {std::size_t{7}, std::size_t{8}}) {
        std::memset(buf, 0xFF, sizeof(buf));
        copyTruncated(buf, cap, std::string("abcde\xE2\x82\xACzzzz", 11));
        EXPECT_EQ(std::strlen(buf), 5u) << "cap=" << cap;
        EXPECT_EQ(std::memcmp(buf, "abcde", 6), 0) << "cap=" << cap;
    }

    // U+1F600 = F0 9F 98 80 (4 bytes) after 4 ASCII bytes: only cap-1 >= 8
    // may keep it; cap-1 = 5..7 back off to the 4 ASCII bytes.
    for (const std::size_t cap : {std::size_t{6}, std::size_t{7}, std::size_t{8}}) {
        std::memset(buf, 0xFF, sizeof(buf));
        copyTruncated(buf, cap, std::string("abcd\xF0\x9F\x98\x80zzzz", 12));
        EXPECT_EQ(std::strlen(buf), 4u) << "cap=" << cap;
    }
    std::memset(buf, 0xFF, sizeof(buf));
    copyTruncated(buf, 9, std::string("abcd\xF0\x9F\x98\x80zzzz", 12));
    EXPECT_EQ(std::strlen(buf), 8u);
    EXPECT_EQ(std::memcmp(buf, "abcd\xF0\x9F\x98\x80", 9), 0);

    // Short enough to fit: no truncation, no backoff — "ab" + é is 4 bytes.
    std::memset(buf, 0xFF, sizeof(buf));
    copyTruncated(buf, 16, std::string("ab\xC3\xA9", 4));
    EXPECT_EQ(std::strlen(buf), 4u);
    EXPECT_EQ(std::memcmp(buf, "ab\xC3\xA9", 5), 0);

    // The facade promises valid UTF-8 even when a byte-oriented filesystem or
    // device descriptor supplies invalid bytes. Invalid bytes become ASCII
    // replacement bytes before truncation instead of crossing the ABI.
    std::memset(buf, 0xFF, sizeof(buf));
    copyTruncated(buf, 16, std::string("a\xFFz", 3));
    EXPECT_EQ(std::strlen(buf), 3u);
    EXPECT_EQ(std::memcmp(buf, "a?z", 4), 0);

    // Overlong and surrogate-shaped sequences are invalid scalar values, not
    // valid UTF-8 to pass through: every offending byte is replaced.
    std::memset(buf, 0xFF, sizeof(buf));
    copyTruncated(buf, 16, std::string("\xC0\xAF", 2));
    EXPECT_EQ(std::strlen(buf), 2u);
    EXPECT_EQ(std::memcmp(buf, "??", 3), 0);
    std::memset(buf, 0xFF, sizeof(buf));
    copyTruncated(buf, 16, std::string("\xED\xA0\x80", 3));
    EXPECT_EQ(std::strlen(buf), 3u);
    EXPECT_EQ(std::memcmp(buf, "???", 4), 0);
}

TEST(ApiScan, AsciiLowerIsLocaleIndependent) {
    // Turkish/Azeri locales turn std::tolower('I') into dotless 'ı' — type
    // tags must be arithmetic ASCII so they are stable on every user machine.
    using byteback::api::asciiLower;
    EXPECT_EQ(asciiLower('I'), 'i');
    for (char c = 'A'; c <= 'Z'; ++c)
        EXPECT_EQ(asciiLower(c), static_cast<char>(c - 'A' + 'a')) << "at " << c;
    for (char c = 'a'; c <= 'z'; ++c)
        EXPECT_EQ(asciiLower(c), c) << "at " << c;
    // Non-letters and non-ASCII bytes pass through unchanged.
    EXPECT_EQ(asciiLower('0'), '0');
    EXPECT_EQ(asciiLower('.'), '.');
    EXPECT_EQ(asciiLower(static_cast<char>(0xC9)), static_cast<char>(0xC9));
}

TEST(ApiScan, SecondConcurrentStartRejected) {
    ApiScanTemp tmpA("byteback_api_scan_conc_a");
    ApiScanTemp tmpB("byteback_api_scan_conc_b");
    auto fatVol = byteback::testfix::buildFat16Volume();
    auto disk = byteback::testfix::buildMbrDiskWithFatPartition(fatVol, 2048);
    tmpA.imagePath = writeImage(disk, "byteback_api_scan_conc_a");
    // Separate image file: session B must reach the slot check, not fail
    // early on a file-sharing conflict with scan A's open handle.
    tmpB.imagePath = writeImage(disk, "byteback_api_scan_conc_b");

    // The latch holds scan A's worker inside its first progress callback, so
    // the scan is deterministically in flight — no timing window.
    struct Latch {
        std::atomic<bool> entered{false};
        std::atomic<bool> release{false};
    } latch;
    const auto latchProgress = [](const bb_scan_progress*, void* user) {
        auto* l = static_cast<Latch*>(user);
        l->entered.store(true, std::memory_order_release);
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (!l->release.load(std::memory_order_acquire) &&
               std::chrono::steady_clock::now() < deadline)
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
    };

    bb_scan_options optsA{};
    optsA.source_id = tmpA.imagePath.c_str();
    optsA.deep = 0;
    optsA.db_path = tmpA.dbPath.c_str();
    bb_scan_session* sessionA = bb_scan_create(&optsA);
    ASSERT_NE(sessionA, nullptr) << bb_last_error();
    ASSERT_EQ(bb_scan_start(sessionA, latchProgress, nullptr, nullptr, &latch), 0) << bb_last_error();
    ASSERT_TRUE(waitFor(latch.entered, 15000)) << "scan A never reached its progress callback";

    bb_scan_options optsB{};
    optsB.source_id = tmpB.imagePath.c_str();
    optsB.deep = 0;
    optsB.db_path = tmpB.dbPath.c_str();
    bb_scan_session* sessionB = bb_scan_create(&optsB);
    ASSERT_NE(sessionB, nullptr) << bb_last_error();

    // Single-active-scan: the second start fails while scan A is in flight.
    EXPECT_LT(bb_scan_start(sessionB, nullptr, nullptr, nullptr, nullptr), 0);
    const char* err = bb_last_error();
    ASSERT_NE(err, nullptr);
    EXPECT_NE(std::string(err).find("already running"), std::string::npos) << err;

    latch.release.store(true, std::memory_order_release);
    bb_scan_destroy(sessionB); // never started: tears down cleanly

    // destroy joins scan A; scanFinished inside that join must have released
    // the slot, so a fresh scan starts first try — the release half of the
    // slot contract.
    bb_scan_destroy(sessionA);

    ScanProbe probe;
    bb_scan_options optsC{};
    optsC.source_id = tmpA.imagePath.c_str();
    optsC.deep = 0;
    optsC.db_path = tmpB.dbPath.c_str();
    bb_scan_session* sessionC = bb_scan_create(&optsC);
    ASSERT_NE(sessionC, nullptr) << bb_last_error();
    EXPECT_EQ(bb_scan_start(sessionC, probeProgress, probeResults, nullptr, &probe), 0)
        << "scan slot not released with scan A teardown: " << bb_last_error();

    EXPECT_TRUE(waitFor(probe.completed, 15000));
    bb_scan_destroy(sessionC);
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

TEST(ApiDrives, IsSsdIsUnknownNotHddWhenUndetermined) {
    // Failure: a failed query leaves the descriptor zeroed, and zero reads as
    // "no seek penalty" (SSD). Failure must map to unknown for every drive.
    EXPECT_EQ(byteback::api::seekPenaltyToIsSsd(false, 0, false), -1);
    EXPECT_EQ(byteback::api::seekPenaltyToIsSsd(false, 1, false), -1);
    EXPECT_EQ(byteback::api::seekPenaltyToIsSsd(false, 0, true), -1);
    EXPECT_EQ(byteback::api::seekPenaltyToIsSsd(false, 1, true), -1);
    // A well-formed reply with a non-boolean value is unknown too.
    EXPECT_EQ(byteback::api::seekPenaltyToIsSsd(true, 2, false), -1);
    EXPECT_EQ(byteback::api::seekPenaltyToIsSsd(true, 2, true), -1);
    // Non-removable: FALSE = no seek penalty = SSD, TRUE = seek penalty = HDD.
    EXPECT_EQ(byteback::api::seekPenaltyToIsSsd(true, 0, false), 1);
    EXPECT_EQ(byteback::api::seekPenaltyToIsSsd(true, 1, false), 0);
    // Removable: FALSE stays SSD; TRUE is not trusted (USB bridges can hide
    // an SSD behind a seek-penalty answer), so it is unknown, never HDD.
    EXPECT_EQ(byteback::api::seekPenaltyToIsSsd(true, 0, true), 1);
    EXPECT_EQ(byteback::api::seekPenaltyToIsSsd(true, 1, true), -1);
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

TEST(ApiScan, DeviceSpellingsNeverImageClassify) {
    // C1: the evidence guard's correctness depends on scan-source identity,
    // not spelling. NT-device namespace forms that resolve to physical
    // devices must scan-classify as drives; forms the facade cannot honour
    // must be rejected outright — never image-classified, because image
    // scans are exempt from the recovery overwrite guard.
    using byteback::api::resolveSource;
    byteback::ScanTarget target{};
    std::string drivePath;
    int driveIndex = -999;
    auto classify = [&](const std::string& id) {
        target = byteback::ScanTarget{};
        drivePath.clear();
        driveIndex = -999;
        const bool ok = resolveSource(id, drivePath, target, driveIndex);
        return std::make_pair(ok, driveIndex);
    };

    // Positive: the extended-length spelling is an alias of the same device
    // object — "\\?\PhysicalDrive0" resolves to the real device (probed in
    // review), so it must classify as the drive, not as a static image.
    EXPECT_EQ(classify("\\\\?\\PhysicalDrive3"), std::make_pair(true, 3));
    EXPECT_TRUE(target.imagePath.empty()) << "device spelling image-classified";
    EXPECT_EQ(classify("\\\\?\\physicaldrive2"), std::make_pair(true, 2)) << "case variant";
    // Pre-existing forms keep working.
    EXPECT_EQ(classify("\\\\.\\PhysicalDrive7"), std::make_pair(true, 7));
    EXPECT_EQ(classify("5"), std::make_pair(true, 5)) << "bare number";

    // Rejected outright: NT device namespace forms that are neither the
    // PhysicalDrive alias nor regular files. Each of these would scan the
    // device while the scan row claims an evidence image.
    for (const std::string bad : {
        "\\\\?\\GLOBALROOT\\Device\\Harddisk0\\DR0",
        "\\Device\\Harddisk0\\Partition1",
        "\\??\\PhysicalDrive1",
        "\\\\?\\Volume{26a3d8f6-1111-4222-8333-100000000000}",
        "\\\\.\\Volume{26a3d8f6-1111-4222-8333-100000000000}",
        "\\\\.\\C:",                       // volume device, not a file
        "\\\\?\\PhysicalDrive",            // missing index
        "\\\\?\\PhysicalDrive12x",         // junk suffix
        "\\\\.\\PhysicalDriveX",           // junk suffix (pre-existing rule)
    }) {
        const auto [ok, idx] = classify(bad);
        EXPECT_FALSE(ok) << bad << " accepted";
        EXPECT_TRUE(target.imagePath.empty()) << bad << " image-classified";
    }

    // Still images: plain paths and extended-length FILE spellings.
    EXPECT_EQ(classify("C:\\evidence\\case.dd"),
              std::make_pair(true, static_cast<int>(byteback::kScanImageDriveIndex)));
    EXPECT_EQ(target.imagePath, "C:\\evidence\\case.dd");
    EXPECT_EQ(classify("\\\\?\\C:\\evidence\\case.dd"),
              std::make_pair(true, static_cast<int>(byteback::kScanImageDriveIndex)));
    EXPECT_EQ(classify("\\\\?\\UNC\\nas\\share\\case.dd"),
              std::make_pair(true, static_cast<int>(byteback::kScanImageDriveIndex)));
    EXPECT_EQ(classify("/tmp/case.dd"),
              std::make_pair(true, static_cast<int>(byteback::kScanImageDriveIndex)));
}

TEST(ApiScan, PhysicalMediaIdentityMatchFailsClosed) {
    PhysicalMediaIdentity original;
    original.captured = true;
    original.model = "USB Model";
    original.serial = "SER123";
    original.sizeBytes = 1024 * 1024;
    original.sectorSize = 512;

    PhysicalMediaIdentity current = original;
    EXPECT_TRUE(byteback::api::physicalMediaIdentityMatches(original, current))
        << "same device serial/model/geometry must match without volume serials";

    current.serial = "OTHER";
    EXPECT_FALSE(byteback::api::physicalMediaIdentityMatches(original, current))
        << "a different device in the same positional slot must reject";
    current = original;
    current.sizeBytes += 512;
    EXPECT_FALSE(byteback::api::physicalMediaIdentityMatches(original, current));
    current = original;
    current.captured = false;
    EXPECT_FALSE(byteback::api::physicalMediaIdentityMatches(original, current));

    // Serial-less devices cannot trust model+size alone. A content-derived
    // boot serial plus size overlap is the corroborating identity.
    original.serial.clear();
    original.model = "Generic Flash";
    original.volumes.push_back({0xAABBCCDD, 4096, 0});
    current = original;
    EXPECT_TRUE(byteback::api::physicalMediaIdentityMatches(original, current));

    current.volumes.front().serial = 0x11223344;
    EXPECT_FALSE(byteback::api::physicalMediaIdentityMatches(original, current));
    current = original;
    current.volumes.front().sizeBytes = 8192;
    EXPECT_FALSE(byteback::api::physicalMediaIdentityMatches(original, current));
    current = original;
    current.volumes.clear();
    EXPECT_FALSE(byteback::api::physicalMediaIdentityMatches(original, current))
        << "serial-less media with no readable volume identity fails closed";
}

TEST(ApiScanClassifier, ForwardSlashDeviceSpellingNeverImageClassifies) {
    // C1 residual: Windows resolves forward-slash device namespace spellings
    // to the same device objects as the backslash forms (probed read-only in
    // review: //?/PhysicalDrive0, //./PhysicalDrive0 and
    // //?/GLOBALROOT/Device/Harddisk0/DR0 all open the real devices). The
    // classifier must normalize slashes before the device-spelling check —
    // never let a device scan pose as an evidence image.
    using byteback::api::resolveSource;
    byteback::ScanTarget target{};
    std::string drivePath;
    int driveIndex = -999;
    auto classify = [&](const std::string& id) {
        target = byteback::ScanTarget{};
        drivePath.clear();
        driveIndex = -999;
        const bool ok = resolveSource(id, drivePath, target, driveIndex);
        return std::make_pair(ok, driveIndex);
    };

#ifdef _WIN32
    // The forward-slash PhysicalDrive aliases are the same device objects as
    // their backslash forms, so they scan-classify as the drive — the scan
    // row then records a physical-drive scan and the evidence guard applies.
    EXPECT_EQ(classify("//?/PhysicalDrive3"), std::make_pair(true, 3));
    EXPECT_TRUE(target.imagePath.empty()) << "device spelling image-classified";
    EXPECT_EQ(classify("//./PhysicalDrive2"), std::make_pair(true, 2));
    EXPECT_TRUE(target.imagePath.empty());
    EXPECT_EQ(classify("//?/physicaldrive4"), std::make_pair(true, 4)) << "case variant";
    // Mixed separators normalize identically.
    EXPECT_EQ(classify("\\/?/PhysicalDrive5"), std::make_pair(true, 5));
    EXPECT_TRUE(target.imagePath.empty());

    // Rejected outright: forward-slash NT device namespace forms. Each of
    // these would scan the device while the scan row claims an image.
    for (const std::string bad : {
        "//?/GLOBALROOT/Device/Harddisk0/DR0",
        "/Device/Harddisk0/Partition1",
        "//?/Volume{26a3d8f6-1111-4222-8333-100000000000}",
        "//./Volume{26a3d8f6-1111-4222-8333-100000000000}",
        "//./C:",                  // volume device, not a file
        "//?/PhysicalDrive",       // missing index
        "//?/PhysicalDrive12x",    // junk suffix
    }) {
        const auto [ok, idx] = classify(bad);
        EXPECT_FALSE(ok) << bad << " accepted";
        EXPECT_TRUE(target.imagePath.empty()) << bad << " image-classified";
    }

    // Ordinary forward-slash FILE spellings still image-classify, with the
    // caller's original spelling passed through untouched.
    EXPECT_EQ(classify("/tmp/case.dd"),
              std::make_pair(true, static_cast<int>(byteback::kScanImageDriveIndex)));
    EXPECT_EQ(target.imagePath, "/tmp/case.dd");
    EXPECT_EQ(classify("//?/C:/evidence/case.dd"),
              std::make_pair(true, static_cast<int>(byteback::kScanImageDriveIndex)));
    EXPECT_EQ(target.imagePath, "//?/C:/evidence/case.dd");
#else
    // POSIX: slash folding is a Windows path-parser behavior. Forward slashes
    // are ordinary pathname bytes here, so spellings that merely LOOK like
    // Windows device namespaces are legitimate image paths and must not be
    // rejected. POSIX device evidence (/dev/...) is rejected separately in
    // attachEvidenceImage, not by the source classifier.
    for (const std::string posixPath : {
        "/Device/case.dd",
        "/Device/Harddisk0/Partition1",
        "/??/case.dd",
        "//?/case.dd",
        "//?/tmp/case.dd",
        "//?/PhysicalDrive3",
    }) {
        const auto [ok, idx] = classify(posixPath);
        EXPECT_TRUE(ok) << posixPath << " rejected on POSIX";
        EXPECT_EQ(idx, static_cast<int>(byteback::kScanImageDriveIndex)) << posixPath;
        EXPECT_EQ(target.imagePath, posixPath) << posixPath << " spelling rewritten";
    }
#endif
}

TEST(ApiScanAudit, EventsLandInScanDbLogAndStartPrecedesEnd) {
    // N1: audit binding is per-scan-db. Two sessions with different db paths
    // created back-to-back must never cross-write lifecycle events into each
    // other's chain, and SCAN_START must precede SCAN_END inside each chain —
    // a tiny scan can otherwise finish before the start event is enqueued.
    // Contamination pre-fix is deterministic here: creating session B before
    // scan A starts rebinds the process-wide singleton to B, so every scan-A
    // event lands in B's file.
    ApiScanTemp tmpA("byteback_api_audit_a");
    ApiScanTemp tmpB("byteback_api_audit_b");
    auto fatVol = byteback::testfix::buildFat16Volume();
    auto disk = byteback::testfix::buildMbrDiskWithFatPartition(fatVol, 2048);
    tmpA.imagePath = writeImage(disk, "byteback_api_audit_a");
    tmpB.imagePath = writeImage(disk, "byteback_api_audit_b");

    bb_scan_options optsA{};
    optsA.source_id = tmpA.imagePath.c_str();
    optsA.deep = 0;
    optsA.db_path = tmpA.dbPath.c_str();
    bb_scan_session* sessionA = bb_scan_create(&optsA);
    ASSERT_NE(sessionA, nullptr) << bb_last_error();

    bb_scan_options optsB{};
    optsB.source_id = tmpB.imagePath.c_str();
    optsB.deep = 0;
    optsB.db_path = tmpB.dbPath.c_str();
    bb_scan_session* sessionB = bb_scan_create(&optsB);
    ASSERT_NE(sessionB, nullptr) << bb_last_error();

    ScanProbe probeA;
    ASSERT_EQ(bb_scan_start(sessionA, probeProgress, probeResults, probeEvents, &probeA), 0)
        << bb_last_error();
    ASSERT_TRUE(waitFor(probeA.completed, 15000)) << "scan A never completed";
    // Destroying A joins its scan thread, so scan B cannot hit the
    // single-active-scan slot when it starts next.
    bb_scan_destroy(sessionA);

    ScanProbe probeB;
    ASSERT_EQ(bb_scan_start(sessionB, probeProgress, probeResults, probeEvents, &probeB), 0)
        << bb_last_error();
    ASSERT_TRUE(waitFor(probeB.completed, 15000)) << "scan B never completed";
    bb_scan_destroy(sessionB);

    // Both loggers are shut down with their sessions, so the chain files are
    // complete on disk here — no drain timing involved.
    auto readLog = [](const std::string& dbPath) {
        std::ifstream in(dbPath + ".audit.log", std::ios::binary);
        return std::string((std::istreambuf_iterator<char>(in)),
                           std::istreambuf_iterator<char>());
    };
    auto countOf = [](const std::string& haystack, const char* needle) {
        size_t count = 0, pos = 0;
        const size_t n = std::strlen(needle);
        while ((pos = haystack.find(needle, pos)) != std::string::npos) {
            ++count;
            pos += n;
        }
        return count;
    };
    const std::string logA = readLog(tmpA.dbPath);
    const std::string logB = readLog(tmpB.dbPath);

    for (const auto* log : {&logA, &logB}) {
        EXPECT_EQ(countOf(*log, "SCAN_START"), 1u) << *log;
        EXPECT_EQ(countOf(*log, "SCAN_END"), 1u) << *log;
        const size_t start = log->find("SCAN_START");
        const size_t end = log->find("SCAN_END");
        ASSERT_NE(start, std::string::npos) << *log;
        ASSERT_NE(end, std::string::npos) << *log;
        EXPECT_LT(start, end) << "SCAN_END precedes SCAN_START in the chain";
    }
    for (const std::string* db : {&tmpA.dbPath, &tmpB.dbPath}) {
        const auto verify = forensic::VerifyAuditChainFile(*db + ".audit.log");
        EXPECT_TRUE(verify.ok) << *db << " chain broken at line " << verify.brokenAt
                               << ": " << verify.detail;
    }
}

// H1/M1 audit lifecycle pin: the registry key must be the canonical database
// file identity, not the verbatim db_path spelling. Two spellings of the
// same file — here a "/./" component, which every supported platform
// resolves — must share ONE logger even while both sessions are alive,
// because two logger objects writing one physical .audit.log fork the hash
// chain (each Initialize reads the same tail and both compute sibling
// next-hashes). A reincarnated logger after full teardown must continue the
// same chain instead of restarting it.
TEST(ApiScanAudit, AliasedDbSpellingsShareOneChain) {
    ApiScanTemp tmp("byteback_api_audit_alias");
    auto fatVol = byteback::testfix::buildFat16Volume();
    auto disk = byteback::testfix::buildMbrDiskWithFatPartition(fatVol, 2048);
    tmp.imagePath = writeImage(disk, "byteback_api_audit_alias");

    const std::filesystem::path dbFs(tmp.dbPath);
    const std::string aliased =
        (dbFs.parent_path() / "." / dbFs.filename()).string();
    ASSERT_NE(aliased, tmp.dbPath) << "alias construction produced no alias";

    bb_scan_options optsA{};
    optsA.source_id = tmp.imagePath.c_str();
    optsA.deep = 0;
    optsA.db_path = tmp.dbPath.c_str();
    bb_scan_session* sessionA = bb_scan_create(&optsA);
    ASSERT_NE(sessionA, nullptr) << bb_last_error();

    bb_scan_options optsB{};
    optsB.source_id = tmp.imagePath.c_str();
    optsB.deep = 0;
    optsB.db_path = aliased.c_str();
    bb_scan_session* sessionB = bb_scan_create(&optsB);
    ASSERT_NE(sessionB, nullptr) << bb_last_error();

    // Structural pin, deterministic: one physical db file means one writer
    // object. Two logger objects here fork the chain regardless of timing.
    EXPECT_EQ(sessionA->auditLogger.get(), sessionB->auditLogger.get())
        << "aliased db spellings opened independent audit loggers";

    ScanProbe probeA;
    ASSERT_EQ(bb_scan_start(sessionA, probeProgress, probeResults, probeEvents, &probeA), 0)
        << bb_last_error();
    ASSERT_TRUE(waitFor(probeA.completed, 15000)) << "scan A never completed";
    bb_scan_destroy(sessionA);

    ScanProbe probeB;
    ASSERT_EQ(bb_scan_start(sessionB, probeProgress, probeResults, probeEvents, &probeB), 0)
        << bb_last_error();
    ASSERT_TRUE(waitFor(probeB.completed, 15000)) << "scan B never completed";
    bb_scan_destroy(sessionB);

    // M1 continuity: a fresh session after full teardown reincarnates the
    // logger; its Initialize must chain onto the dead logger's final tail.
    bb_scan_session* sessionC = bb_scan_create(&optsA);
    ASSERT_NE(sessionC, nullptr) << bb_last_error();
    ScanProbe probeC;
    ASSERT_EQ(bb_scan_start(sessionC, probeProgress, probeResults, probeEvents, &probeC), 0)
        << bb_last_error();
    ASSERT_TRUE(waitFor(probeC.completed, 15000)) << "scan C never completed";
    bb_scan_destroy(sessionC);

    const auto verify =
        forensic::VerifyAuditChainFile(tmp.dbPath + ".audit.log");
    EXPECT_TRUE(verify.ok) << "chain broken at line " << verify.brokenAt
                           << ": " << verify.detail;
    std::ifstream in(tmp.dbPath + ".audit.log", std::ios::binary);
    const std::string log((std::istreambuf_iterator<char>(in)),
                          std::istreambuf_iterator<char>());
    size_t count = 0, pos = 0;
    while ((pos = log.find("SCAN_START", pos)) != std::string::npos) {
        ++count;
        pos += 10;
    }
    EXPECT_EQ(count, 3u) << log;
}

// M4 alias coverage: every spelling the filesystem resolves to the same db
// file must key to the same logger. The pin is structural and deterministic
// — logger object identity at create time, no scan timing involved. Case
// folding is genuinely volume-dependent on Windows (per-directory case
// sensitivity is a supported NTFS configuration), so the case-variant row
// probes the volume first and is skipped where spellings are distinct files.
TEST(ApiScanAudit, SlashCaseAndRelativeAliasesShareOneLogger) {
    ApiScanTemp tmp("byteback_api_audit_alias2");
    auto fatVol = byteback::testfix::buildFat16Volume();
    auto disk = byteback::testfix::buildMbrDiskWithFatPartition(fatVol, 2048);
    tmp.imagePath = writeImage(disk, "byteback_api_audit_alias2");

    bb_scan_options baseOpts{};
    baseOpts.source_id = tmp.imagePath.c_str();
    baseOpts.deep = 0;
    baseOpts.db_path = tmp.dbPath.c_str();
    bb_scan_session* primary = bb_scan_create(&baseOpts);
    ASSERT_NE(primary, nullptr) << bb_last_error();
    forensic::AuditLogger* const shared = primary->auditLogger.get();
    ASSERT_NE(shared, nullptr);

    struct AliasRow {
        std::string label;
        std::string spelling;
    };
    std::vector<AliasRow> aliases;
    const std::filesystem::path dbFs(tmp.dbPath);

    // Portable: "/./" component — every supported platform resolves it.
    aliases.push_back({"dotdot", (dbFs.parent_path() / "." / dbFs.filename()).string()});

    // Portable: relative spelling of the same absolute file, when the
    // process cwd can express one (same volume on Windows — otherwise the
    // error code is set and the row is dropped).
    {
        std::error_code ec;
        const auto rel = std::filesystem::relative(dbFs, ec);
        if (!ec && !rel.empty() && rel != dbFs)
            aliases.push_back({"relative", rel.string()});
    }

#ifdef _WIN32
    // Windows volumes are slash-agnostic: flip every separator.
    {
        std::string slashy = tmp.dbPath;
        for (char& c : slashy) {
            if (c == '\\') c = '/';
        }
        if (slashy != tmp.dbPath) aliases.push_back({"slashes", slashy});
    }

    // Case-variant of the file name — but only where the volume actually
    // treats the spellings as one file. NTFS per-directory case sensitivity
    // is user-enableable without elevation, so probe rather than assume.
    {
        const auto probePath = bytebackTestTemp("byteback_api_caseprobe", ".bin");
        {
            std::ofstream probe(probePath, std::ios::binary | std::ios::trunc);
            probe << "x";
        }
        std::string upperProbe = probePath.string();
        for (char& c : upperProbe) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
        const bool caseInsensitive =
            upperProbe != probePath.string() && std::filesystem::exists(upperProbe);
        std::filesystem::remove(probePath);
        if (caseInsensitive) {
            std::string upper = tmp.dbPath;
            const auto slash = upper.find_last_of("\\/");
            for (size_t i = (slash == std::string::npos) ? 0 : slash + 1; i < upper.size(); ++i)
                upper[i] = static_cast<char>(std::toupper(static_cast<unsigned char>(upper[i])));
            if (upper != tmp.dbPath) aliases.push_back({"case", upper});
        }
    }
#endif

    ASSERT_FALSE(aliases.empty()) << "no alias spelling constructible on this host";
    for (const AliasRow& row : aliases) {
        bb_scan_options opts = baseOpts;
        opts.db_path = row.spelling.c_str();
        bb_scan_session* aliased = bb_scan_create(&opts);
        ASSERT_NE(aliased, nullptr) << row.label << ": " << bb_last_error();
        EXPECT_EQ(aliased->auditLogger.get(), shared)
            << row.label << " alias opened an independent audit logger";
        bb_scan_destroy(aliased);
    }
    bb_scan_destroy(primary);
}

// M1/M4 concurrency pin: teardown of the last session on a db and creation
// of the next session for the same db race by nature. The replacement
// logger must never Initialize (read the chain tail, start writing) while
// the dying logger is still draining — that interleaving forks the hash
// chain. This hammer cannot force the exact window black-box, but it
// exercises the machinery heavily across overlapping destroy/create pairs;
// the structural guarantee is the registry wait-loop, and a forked chain
// here is a hard failure regardless of which interleaving produced it.
TEST(ApiScanAudit, ConcurrentTeardownReincarnationKeepsChainIntact) {
    ApiScanTemp tmp("byteback_api_audit_conc");
    auto fatVol = byteback::testfix::buildFat16Volume();
    auto disk = byteback::testfix::buildMbrDiskWithFatPartition(fatVol, 2048);
    tmp.imagePath = writeImage(disk, "byteback_api_audit_conc");

    const auto makeOpts = [&] {
        bb_scan_options opts{};
        opts.source_id = tmp.imagePath.c_str();
        opts.deep = 0;
        opts.db_path = tmp.dbPath.c_str();
        return opts;
    };

    // Warm the store once single-threaded: concurrent FIRST-open of one db
    // races schema DDL across connections (a pre-existing MetadataStore
    // write-transaction contention this audit fix does not scope), and the
    // hammer targets audit destroy/create overlap, not schema creation.
    {
        bb_scan_options warm = makeOpts();
        bb_scan_session* w = bb_scan_create(&warm);
        ASSERT_NE(w, nullptr) << bb_last_error();
        bb_scan_destroy(w);
    }

    constexpr int kIterations = 40;
    std::atomic<int> completedCycles{0};
    std::atomic<int> openFailures{0};
    const auto worker = [&] {
        for (int i = 0; i < kIterations; ++i) {
            bb_scan_options opts = makeOpts();
            bb_scan_session* s = bb_scan_create(&opts);
            if (!s) {
                // Same-db opens must serialize on SQLite's busy timeout now;
                // a failed open is the contention defect this hammer used to
                // tolerate, not benign timing noise.
                openFailures.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
            // Deepen the dying logger's drain queue: a long drain keeps the
            // registry mutex busy, which is exactly what delays a pending
            // deleter past a concurrent creator's Initialize in the unsafe
            // ordering — the race window this hammer needs to be wide.
            for (int k = 0; k < 150; ++k)
                s->auditLogger->LogEvent("HAMMER_FILL | noise");
            bb_scan_destroy(s);
            completedCycles.fetch_add(1, std::memory_order_relaxed);
        }
    };
    std::thread t1(worker);
    std::thread t2(worker);
    t1.join();
    t2.join();
    // Every overlapping create/destroy cycle must complete now that same-db
    // opens wait on SQLite's busy timeout; accepting only a majority made the
    // lock-contention defect a timing-dependent red/green oracle.
    EXPECT_EQ(openFailures.load(), 0)
        << "overlapping same-db opens lost the write lock despite the busy timeout";
    EXPECT_EQ(completedCycles.load(), 2 * kIterations)
        << "not every overlapping create/destroy cycle completed";

    const auto verify =
        forensic::VerifyAuditChainFile(tmp.dbPath + ".audit.log");
    EXPECT_TRUE(verify.ok) << "chain forked under concurrent teardown/reincarnation"
                           << " at line " << verify.brokenAt << ": " << verify.detail;
}

// ---- paged query (bb_query_files) ----

namespace {

struct QueryProbe {
    std::mutex mu;
    std::vector<bb_file_entry> streamed; // every entry streamed since start
    std::atomic<int> resets{0};
    std::atomic<int> terminal{0};
    std::atomic<bool> paused{false};
    // Reset fixture only: latch the first progress tick that reports a file.
    std::atomic<bool> latchUsed{false};
    std::atomic<bool> latchEntered{false};
    std::atomic<bool> latchRelease{false};
    // Mid-scan insert: latch the first results callback (scanFinished, rows committed).
    std::atomic<bool> batchUsed{false};
    std::atomic<bool> batchEntered{false};
    std::atomic<bool> batchRelease{false};
    // Reset race: latch the first RESET (after the bump and the clear).
    std::atomic<bool> resetUsed{false};
    std::atomic<bool> resetEntered{false};
    std::atomic<bool> resetRelease{false};
};

void queryResults(const bb_file_entry* batch, uint32_t count, void* user) {
    auto* x = static_cast<QueryProbe*>(user);
    std::lock_guard<std::mutex> lock(x->mu);
    x->streamed.insert(x->streamed.end(), batch, batch + count);
}

void queryEvents(bb_scan_event_kind kind, const char*, void* user) {
    auto* x = static_cast<QueryProbe*>(user);
    switch (kind) {
    case BB_SCAN_EVENT_RESET: x->resets.fetch_add(1); break;
    case BB_SCAN_EVENT_PAUSED: x->paused.store(true); break;
    case BB_SCAN_EVENT_COMPLETED:
    case BB_SCAN_EVENT_STOPPED:
    case BB_SCAN_EVENT_FAILED: x->terminal.fetch_add(1); break;
    default: break;
    }
}

void queryLatchProgress(const bb_scan_progress* p, void* user) {
    auto* x = static_cast<QueryProbe*>(user);
    if (!p || p->files_found == 0 || x->latchUsed.exchange(true)) return;
    x->latchEntered.store(true);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
    while (!x->latchRelease.load() && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
}

// Parks the calling scan thread until release is set (15 s bound, so a
// broken test cannot hang the suite).
void parkUntil(const std::atomic<bool>& release) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
    while (!release.load() && std::chrono::steady_clock::now() < deadline)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
}

// First delivered batch: in scanFinished every row is already committed, the
// store lock is not held, and the session is still Running.
void queryBatchLatch(const bb_file_entry* batch, uint32_t count, void* user) {
    queryResults(batch, count, user);
    auto* x = static_cast<QueryProbe*>(user);
    if (x->batchUsed.exchange(true)) return;
    x->batchEntered.store(true);
    parkUntil(x->batchRelease);
}

// First RESET: fires after the generation bump and the row clear, before any
// replacement row is buffered.
void queryResetLatch(bb_scan_event_kind kind, const char* error, void* user) {
    queryEvents(kind, error, user);
    auto* x = static_cast<QueryProbe*>(user);
    if (kind != BB_SCAN_EVENT_RESET || x->resetUsed.exchange(true)) return;
    x->resetEntered.store(true);
    parkUntil(x->resetRelease);
}

// Scope guard for tests whose scan thread can park inside a latch callback
// that references the stack probe. Declared after the probe, so it runs first:
// on success and on ASSERT failure alike it releases every latch and destroys
// the session (joining the scan thread) before the probe goes out of scope.
struct ParkedScanGuard {
    QueryProbe& probe;
    bb_scan_session* session;
    ~ParkedScanGuard() {
        probe.latchRelease.store(true);
        probe.batchRelease.store(true);
        probe.resetRelease.store(true);
        bb_scan_destroy(session);
    }
};

// Progress handler for the retry-branch test. It runs inside bb_query_files'
// SELECT, i.e. between the two generation loads. Armed once, it either bumps
// the generation or clears the rows and then bumps, in production order. With
// bumpAlways it bumps on every callback, so no attempt can settle.
struct RetryHook {
    bb_scan_session* session = nullptr;
    bool clearRows = false;
    bool bumpAlways = false;
    std::atomic<bool> armed{false};
    bool clearOk = true;
};

int retryProgress(void* user) {
    auto* h = static_cast<RetryHook*>(user);
    if (h->bumpAlways) {
        h->session->resultsGeneration.fetch_add(1);
    } else if (h->armed.exchange(false)) {
        if (h->clearRows)
            h->clearOk = h->session->store.clearScanRecords(h->session->scanId);
        h->session->resultsGeneration.fetch_add(1);
    }
    return 0;
}

// The reader connection is only used under queryMu, so the handler is
// installed and removed under it too.
void setRetryHook(bb_scan_session* s, RetryHook* hook) {
    std::lock_guard<std::mutex> lock(s->queryMu);
    sqlite3_progress_handler(s->queryDb, hook ? 1 : 0, hook ? retryProgress : nullptr, hook);
}

// Deep-scan fixture: TEST.TXT plus two carved PNGs in unallocated space.
std::string writeQueryFixture(const std::string& stem) {
    auto fatVol = byteback::testfix::buildFat16Volume();
    auto disk = byteback::testfix::buildMbrDiskWithFatPartition(fatVol, 2048);
    const auto png = byteback::testfix::buildMinimalValidPng();
    for (const size_t sector : {size_t{3000}, size_t{3500}})
        std::memcpy(disk.data() + (2048 + sector) * size_t{512}, png.data(), png.size());
    return writeImage(disk, stem);
}

void expectSameEntry(const bb_file_entry& a, const bb_file_entry& b) {
    EXPECT_EQ(a.file_id, b.file_id);
    EXPECT_STREQ(a.path, b.path);
    EXPECT_STREQ(a.name, b.name);
    EXPECT_EQ(a.size_bytes, b.size_bytes);
    EXPECT_EQ(a.confidence_tier, b.confidence_tier);
    EXPECT_EQ(a.type_tag, b.type_tag);
}

// Bound on any walk: a keyset that stops advancing (e.g. `>=`) must fail
// fast, not spin.
constexpr size_t kMaxWalkRows = 1000;

// Walks every keyset page of the given size. Every page must succeed and
// report one generation; rows come back in read order.
void walkPages(bb_scan_session* session, uint32_t limit, std::vector<bb_file_entry>& rows,
               uint32_t& generation) {
    std::vector<bb_file_entry> page(limit);
    uint64_t cursor = 0;
    rows.clear();
    for (;;) {
        uint32_t n = 0;
        uint32_t gen = 0;
        ASSERT_EQ(bb_query_files(session, cursor, limit, page.data(), &n, &gen), 0)
            << bb_last_error();
        if (cursor == 0) generation = gen;
        else EXPECT_EQ(gen, generation) << "generation changed mid-walk";
        if (n == 0) break;
        rows.insert(rows.end(), page.begin(), page.begin() + n);
        cursor = page[n - 1].file_id;
        ASSERT_LE(rows.size(), kMaxWalkRows) << "walk does not terminate: cursor not advancing";
    }
}

} // namespace

TEST(ApiQuery, PagesAreKeysetOrderedAndExhaustive) {
    ApiScanTemp tmp("byteback_api_query_pages");
    tmp.imagePath = writeQueryFixture("byteback_api_query_pages");
    QueryProbe probe;
    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 1;
    opts.db_path = tmp.dbPath.c_str();
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ASSERT_EQ(bb_scan_start(session, nullptr, queryResults, queryEvents, &probe), 0)
        << bb_last_error();
    ASSERT_TRUE(waitForCounterAtLeast(probe.terminal, 1, 30000))
        << "scan never reached a terminal event";

    std::vector<bb_file_entry> rows;
    uint32_t generation = 99;
    walkPages(session, 2, rows, generation);

    std::vector<bb_file_entry> streamed;
    {
        std::lock_guard<std::mutex> lock(probe.mu);
        streamed = probe.streamed;
    }
    std::sort(streamed.begin(), streamed.end(),
              [](const bb_file_entry& a, const bb_file_entry& b) { return a.file_id < b.file_id; });
    ASSERT_GE(streamed.size(), 3u) << "deep fixture should stream TEST.TXT and both PNGs";
    EXPECT_EQ(generation, 0u) << "no RESET fired, so the first generation is 0";
    ASSERT_EQ(rows.size(), streamed.size()) << "paged walk lost or invented rows";
    for (size_t i = 0; i < rows.size(); ++i) {
        if (i > 0) EXPECT_LT(rows[i - 1].file_id, rows[i].file_id) << "keyset order broken at " << i;
        expectSameEntry(rows[i], streamed[i]);
    }
    bb_scan_destroy(session);
}

TEST(ApiQuery, RowsInsertedBetweenPagesAreNeitherSkippedNorDuplicated) {
    ApiScanTemp tmp("byteback_api_query_insert");
    tmp.imagePath = writeQueryFixture("byteback_api_query_insert");
    QueryProbe probe;
    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 1;
    opts.db_path = tmp.dbPath.c_str();
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ParkedScanGuard guard{probe, session};
    ASSERT_EQ(bb_scan_start(session, nullptr, queryBatchLatch, queryEvents, &probe), 0)
        << bb_last_error();
    ASSERT_TRUE(waitFor(probe.batchEntered, 15000)) << "scan never delivered its first batch";

    // Live session: the scan thread is parked in scanFinished with every row
    // committed. Read page 1 (one row) from here.
    std::vector<bb_file_entry> page(1);
    uint32_t n = 0;
    uint32_t gen = 0;
    ASSERT_EQ(bb_query_files(session, 0, 1, page.data(), &n, &gen), 0) << bb_last_error();
    ASSERT_EQ(n, 1u);
    std::vector<uint64_t> walked{page[0].file_id};

    // Rows land after the cursor mid-walk: two for this scan, and one for a
    // second scan in the same db that the keyset must never return.
    const int64_t otherScan = session->store.createScan(0, "quick", 0);
    ASSERT_GT(otherScan, 0);
    byteback::FileRecord late;
    late.name = "LATE.BIN";
    late.extension = ".bin";
    late.path = "LATE.BIN";
    late.sizeBytes = 7;
    late.confidence = 60;
    late.category = "Other";
    late.source = "carve";
    ASSERT_TRUE(session->store.insertFilesBatch(session->scanId, {late, late}));
    ASSERT_TRUE(session->store.insertFilesBatch(otherScan, {late}));

    // Walk the rest of the live session one row per page.
    uint64_t cursor = walked.back();
    for (;;) {
        ASSERT_EQ(bb_query_files(session, cursor, 1, page.data(), &n, &gen), 0)
            << bb_last_error();
        if (n == 0) break;
        walked.push_back(page[0].file_id);
        cursor = page[0].file_id;
        // EXPECT, not ASSERT: the scan thread is parked and must still be released.
        if (walked.size() > kMaxWalkRows) {
            ADD_FAILURE() << "walk does not terminate: cursor not advancing";
            break;
        }
    }

    // Release the scan and let it finish, then compare against the store.
    probe.batchRelease.store(true);
    ASSERT_TRUE(waitForCounterAtLeast(probe.terminal, 1, 30000))
        << "scan never finished after release";
    std::vector<uint64_t> expected;
    for (const int64_t id : session->store.getFileIdsAfter(session->scanId, 0))
        expected.push_back(static_cast<uint64_t>(id));
    ASSERT_EQ(expected.size(), 5u) << "three streamed rows plus two inserted";
    EXPECT_EQ(walked, expected) << "rows skipped, duplicated or taken from another scan";
}

TEST(ApiQuery, ResetRaceNeverMixesGenerations) {
    ApiScanTemp tmp("byteback_api_query_reset_race");
    tmp.imagePath = writeQueryFixture("byteback_api_query_reset_race");
    QueryProbe probe;
    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 1;
    opts.db_path = tmp.dbPath.c_str();
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    // Same metadata-incomplete pause→resume shape as GenerationIncrementsOnReset.
    ParkedScanGuard guard{probe, session};
    ASSERT_EQ(bb_scan_start(session, queryLatchProgress, queryResults, queryResetLatch, &probe), 0)
        << bb_last_error();
    ASSERT_TRUE(waitFor(probe.latchEntered, 15000)) << "scan never reported a found file";
    ASSERT_EQ(bb_scan_pause(session), 0) << bb_last_error();
    probe.latchRelease.store(true);
    ASSERT_TRUE(waitFor(probe.paused, 15000)) << "scan never paused";

    std::vector<bb_file_entry> before;
    uint32_t genBefore = 99;
    walkPages(session, 8, before, genBefore);
    ASSERT_FALSE(before.empty()) << "paused scan shows no rows";
    std::vector<uint64_t> preIds;
    for (const auto& r : before) preIds.push_back(r.file_id);

    // A reader in flight across the RESET. Each page is one snapshot, so every
    // id on it must belong to the generation the page reports.
    std::atomic<bool> stop{false};
    std::atomic<int> calls{0};
    std::atomic<int> failures{0};
    std::atomic<int> violations{0};
    std::atomic<int> postPages{0};
    std::thread reader([&] {
        std::vector<bb_file_entry> page(8);
        while (!stop.load()) {
            uint32_t n = 0;
            uint32_t gen = 0;
            if (bb_query_files(session, 0, 8, page.data(), &n, &gen) != 0) {
                failures.fetch_add(1);
                continue;
            }
            calls.fetch_add(1);
            if (gen != genBefore && gen != genBefore + 1) {
                violations.fetch_add(1);
                continue;
            }
            const bool expectPre = gen == genBefore;
            for (uint32_t i = 0; i < n; ++i) {
                const bool isPre = std::find(preIds.begin(), preIds.end(), page[i].file_id) !=
                                   preIds.end();
                if (isPre != expectPre) violations.fetch_add(1);
            }
            if (gen == genBefore + 1 && n > 0) postPages.fetch_add(1);
        }
    });

    // No ASSERT between starting the reader and joining it.
    const int resumeRc = bb_scan_resume(session);
    const bool resetReached = resumeRc == 0 && waitFor(probe.resetEntered, 30000);
    if (resetReached) {
        // The scan thread is parked after the bump and the clear: this read
        // must already report the new generation with no rows.
        std::vector<bb_file_entry> page(8);
        uint32_t n = 99;
        uint32_t gen = 99;
        EXPECT_EQ(bb_query_files(session, 0, 8, page.data(), &n, &gen), 0) << bb_last_error();
        EXPECT_EQ(gen, genBefore + 1) << "RESET did not advance the generation before it fired";
        EXPECT_EQ(n, 0u) << "cleared generation still returned rows at RESET";
    }
    probe.resetRelease.store(true);
    const bool finished = waitForCounterAtLeast(probe.terminal, 1, 30000);
    stop.store(true);
    reader.join();

    ASSERT_EQ(resumeRc, 0) << bb_last_error();
    ASSERT_TRUE(resetReached) << "resumed scan never reached RESET";
    ASSERT_TRUE(finished) << "resumed scan never completed";
    EXPECT_EQ(probe.resets.load(), 1);
    EXPECT_GT(calls.load(), 0) << "reader never completed a query";
    EXPECT_EQ(failures.load(), 0) << "a query failed during the reset";
    EXPECT_EQ(violations.load(), 0)
        << "a page mixed generations or labelled rows with the wrong generation";
    EXPECT_GT(postPages.load(), 0) << "reader never observed the replacement generation";

    std::vector<bb_file_entry> after;
    uint32_t genAfter = 99;
    walkPages(session, 8, after, genAfter);
    EXPECT_EQ(genAfter, genBefore + 1);
    ASSERT_FALSE(after.empty()) << "replacement generation has no rows";
}

TEST(ApiQuery, GenerationIncrementsOnReset) {
    ApiScanTemp tmp("byteback_api_query_reset");
    tmp.imagePath = writeQueryFixture("byteback_api_query_reset");
    QueryProbe probe;
    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 1;
    opts.db_path = tmp.dbPath.c_str();
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    // Same metadata-incomplete pause→resume shape as ApiScanReset: the resume
    // re-walks the tables and RESET replaces the generation.
    ParkedScanGuard guard{probe, session};
    ASSERT_EQ(bb_scan_start(session, queryLatchProgress, queryResults, queryEvents, &probe), 0)
        << bb_last_error();
    ASSERT_TRUE(waitFor(probe.latchEntered, 15000)) << "scan never reported a found file";
    ASSERT_EQ(bb_scan_pause(session), 0) << bb_last_error();
    probe.latchRelease.store(true);
    ASSERT_TRUE(waitFor(probe.paused, 15000)) << "scan never paused";

    std::vector<bb_file_entry> before;
    uint32_t genBefore = 99;
    walkPages(session, 2, before, genBefore);
    ASSERT_FALSE(before.empty()) << "paused scan shows no rows";

    ASSERT_EQ(bb_scan_resume(session), 0) << bb_last_error();
    ASSERT_TRUE(waitForCounterAtLeast(probe.terminal, 1, 30000)) << "resumed scan never completed";
    ASSERT_EQ(probe.resets.load(), 1) << "metadata-incomplete resume did not reset the generation";

    std::vector<bb_file_entry> after;
    uint32_t genAfter = 99;
    walkPages(session, 2, after, genAfter);
    EXPECT_EQ(genBefore, 0u) << "a fresh session starts at generation 0";
    EXPECT_EQ(genAfter, genBefore + 1) << "RESET must advance the generation by one";
    ASSERT_FALSE(after.empty()) << "replacement generation has no rows";
    uint64_t maxBefore = 0;
    for (const auto& old : before) maxBefore = std::max(maxBefore, old.file_id);
    uint64_t minAfter = UINT64_MAX;
    for (const auto& now : after) minAfter = std::min(minAfter, now.file_id);
    EXPECT_GT(minAfter, maxBefore)
        << "replacement ids must lie above every pre-reset id (resetWatermark)";
}

TEST(ApiQuery, FailedResetServesNoPageAfterwards) {
    ApiScanTemp tmp("byteback_api_query_reset_fail");
    tmp.imagePath = writeQueryFixture("byteback_api_query_reset_fail");
    QueryProbe probe;
    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 1;
    opts.db_path = tmp.dbPath.c_str();
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ParkedScanGuard guard{probe, session};
    ASSERT_EQ(bb_scan_start(session, queryLatchProgress, queryResults, queryEvents, &probe), 0)
        << bb_last_error();
    ASSERT_TRUE(waitFor(probe.latchEntered, 15000)) << "scan never reported a found file";
    ASSERT_EQ(bb_scan_pause(session), 0) << bb_last_error();
    probe.latchRelease.store(true);
    ASSERT_TRUE(waitFor(probe.paused, 15000)) << "scan never paused";

    // Injected fault: the RESET clear deletes from files, so the whole clear rolls back.
    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open_v2(tmp.dbPath.c_str(), &db, SQLITE_OPEN_READWRITE, nullptr), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(db,
                           "CREATE TRIGGER byteback_test_fail_clear BEFORE DELETE ON files "
                           "BEGIN SELECT RAISE(ABORT, 'injected clear failure'); END;",
                           nullptr, nullptr, nullptr),
              SQLITE_OK);
    sqlite3_close(db);

    ASSERT_EQ(bb_scan_resume(session), 0) << bb_last_error();
    ASSERT_TRUE(waitForCounterAtLeast(probe.terminal, 1, 30000)) << "failed reset never ended the scan";
    ASSERT_EQ(probe.resets.load(), 1) << "the injected fault was never reached by RESET";

    std::vector<bb_file_entry> page(8);
    uint32_t n = 0;
    uint32_t gen = 0;
    EXPECT_EQ(bb_query_files(session, 0, 8, page.data(), &n, &gen), -1)
        << "a page was served after the reset failed";
    EXPECT_NE(std::string(bb_last_error()).find("could not be reset"), std::string::npos)
        << bb_last_error();
}

void noopProgress(const bb_scan_progress*, void*) {}

TEST(ApiPreview, CarvedPngPreviewsAsImageBytes) {
    ApiScanTemp tmp("byteback_api_preview_image");
    tmp.imagePath = writeQueryFixture("byteback_api_preview_image");
    QueryProbe probe;
    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 1;
    opts.db_path = tmp.dbPath.c_str();
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ParkedScanGuard guard{probe, session};
    ASSERT_EQ(bb_scan_start(session, noopProgress, queryResults, queryEvents, &probe), 0)
        << bb_last_error();
    ASSERT_TRUE(waitForCounterAtLeast(probe.terminal, 1, 30000)) << "scan never finished";

    std::vector<bb_file_entry> rows;
    uint32_t generation = 0;
    walkPages(session, 64, rows, generation);
    uint64_t pngId = 0;
    for (const auto& row : rows) {
        const std::string name(row.name);
        if (name.size() > 4 && name.compare(name.size() - 4, 4, ".png") == 0) pngId = row.file_id;
    }
    ASSERT_NE(pngId, 0u) << "carved PNG is not in the scan results";

    std::vector<uint8_t> buf(64 * 1024);
    bb_preview_info info{};
    const int n = bb_read_preview(session, pngId, buf.data(), static_cast<uint32_t>(buf.size()), &info);
    ASSERT_GT(n, 0) << bb_last_error();
    EXPECT_EQ(info.kind, BB_PREVIEW_IMAGE);
    EXPECT_STREQ(info.mime, "image/png");
    ASSERT_GE(buf.size(), size_t{4});
    EXPECT_EQ(buf[0], 0x89);
    EXPECT_EQ(buf[1], 'P');
    EXPECT_EQ(buf[2], 'N');
    EXPECT_EQ(buf[3], 'G');
}

TEST(ApiPreview, UnknownIdAndSmallBufferAreErrors) {
    ApiScanTemp tmp("byteback_api_preview_errors");
    tmp.imagePath = writeQueryFixture("byteback_api_preview_errors");
    QueryProbe probe;
    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 1;
    opts.db_path = tmp.dbPath.c_str();
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ParkedScanGuard guard{probe, session};
    ASSERT_EQ(bb_scan_start(session, noopProgress, queryResults, queryEvents, &probe), 0)
        << bb_last_error();
    ASSERT_TRUE(waitForCounterAtLeast(probe.terminal, 1, 30000)) << "scan never finished";

    std::vector<uint8_t> buf(64 * 1024);
    bb_preview_info info{};
    EXPECT_EQ(bb_read_preview(session, 999999, buf.data(), static_cast<uint32_t>(buf.size()), &info), -1);
    EXPECT_NE(std::string(bb_last_error()).find("not in scan results"), std::string::npos);
    EXPECT_EQ(bb_read_preview(session, 1, buf.data(), 1024, &info), -1);
    EXPECT_NE(std::string(bb_last_error()).find("smaller than the preview prefix"), std::string::npos);
}

TEST(ApiUnlock, LuksContainerScansWithThePassphrase) {
    ApiScanTemp tmp("byteback_api_unlock_luks");
    auto fatVol = byteback::testfix::buildFat16Volume();
    const auto png = byteback::testfix::buildMinimalValidPng();
    for (const size_t sector : {size_t{3000}, size_t{3500}})
        std::memcpy(fatVol.data() + sector * size_t{512}, png.data(), png.size());
    tmp.imagePath = writeImage(byteback::wrapLuks1(fatVol, "correct horse"), "byteback_api_unlock_luks");
    EXPECT_EQ(bb_detect_encryption(tmp.imagePath.c_str()), BB_ENCRYPTION_LUKS1);

    QueryProbe probe;
    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 1;
    opts.db_path = tmp.dbPath.c_str();
    opts.unlock_kind = BB_UNLOCK_LUKS1;
    opts.unlock_secret = "correct horse";
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ParkedScanGuard guard{probe, session};
    ASSERT_EQ(bb_scan_start(session, noopProgress, queryResults, queryEvents, &probe), 0)
        << bb_last_error();
    ASSERT_TRUE(waitForCounterAtLeast(probe.terminal, 1, 30000)) << "scan never finished";

    std::vector<bb_file_entry> rows;
    uint32_t generation = 0;
    walkPages(session, 64, rows, generation);
    bool sawPng = false;
    for (const auto& row : rows) {
        const std::string name(row.name);
        if (name.size() > 4 && name.compare(name.size() - 4, 4, ".png") == 0) sawPng = true;
    }
    EXPECT_TRUE(sawPng) << "the decrypted payload was not scanned";
}

TEST(ApiUnlock, Luks2ContainerScansWithThePassphrase) {
    ApiScanTemp tmp("byteback_api_unlock_luks2");
    auto fatVol = byteback::testfix::buildFat16Volume();
    const auto png = byteback::testfix::buildMinimalValidPng();
    for (const size_t sector : {size_t{3000}, size_t{3500}})
        std::memcpy(fatVol.data() + sector * size_t{512}, png.data(), png.size());
    tmp.imagePath = writeImage(byteback::wrapLuks2(fatVol, "correct horse"), "byteback_api_unlock_luks2");
    EXPECT_EQ(bb_detect_encryption(tmp.imagePath.c_str()), BB_ENCRYPTION_LUKS2);

    QueryProbe probe;
    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 1;
    opts.db_path = tmp.dbPath.c_str();
    opts.unlock_kind = BB_UNLOCK_LUKS2;
    opts.unlock_secret = "correct horse";
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ParkedScanGuard guard{probe, session};
    ASSERT_EQ(bb_scan_start(session, noopProgress, queryResults, queryEvents, &probe), 0)
        << bb_last_error();
    ASSERT_TRUE(waitForCounterAtLeast(probe.terminal, 1, 30000)) << "scan never finished";

    std::vector<bb_file_entry> rows;
    uint32_t generation = 0;
    walkPages(session, 64, rows, generation);
    bool sawPng = false;
    for (const auto& row : rows) {
        const std::string name(row.name);
        if (name.size() > 4 && name.compare(name.size() - 4, 4, ".png") == 0) sawPng = true;
    }
    EXPECT_TRUE(sawPng) << "the decrypted LUKS2 payload was not scanned";
}

TEST(ApiUnlock, VeraCryptContainerScansWithThePassword) {
    ApiScanTemp tmp("byteback_api_unlock_veracrypt");
    auto fatVol = byteback::testfix::buildFat16Volume();
    const auto png = byteback::testfix::buildMinimalValidPng();
    for (const size_t sector : {size_t{3000}, size_t{3500}})
        std::memcpy(fatVol.data() + sector * size_t{512}, png.data(), png.size());
    tmp.imagePath = writeImage(byteback::wrapVeraCrypt(fatVol, "correct horse"), "byteback_api_unlock_veracrypt");
    EXPECT_EQ(bb_detect_encryption(tmp.imagePath.c_str()), BB_ENCRYPTION_NONE)
        << "VeraCrypt has no reliable plaintext signature";

    QueryProbe probe;
    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 1;
    opts.db_path = tmp.dbPath.c_str();
    opts.unlock_kind = BB_UNLOCK_VERACRYPT;
    opts.unlock_secret = "correct horse";
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ParkedScanGuard guard{probe, session};
    ASSERT_EQ(bb_scan_start(session, noopProgress, queryResults, queryEvents, &probe), 0)
        << bb_last_error();
    ASSERT_TRUE(waitForCounterAtLeast(probe.terminal, 1, 30000)) << "scan never finished";

    std::vector<bb_file_entry> rows;
    uint32_t generation = 0;
    walkPages(session, 64, rows, generation);
    bool sawPng = false;
    for (const auto& row : rows) {
        const std::string name(row.name);
        if (name.size() > 4 && name.compare(name.size() - 4, 4, ".png") == 0) sawPng = true;
    }
    EXPECT_TRUE(sawPng) << "the decrypted VeraCrypt payload was not scanned";
}


TEST(ApiUnlock, FileVault2ContainerScansWithPassword) {
    apfsfv2::EncContainer c = apfsfv2::buildEncryptedContainer();
    ApiScanTemp tmp("byteback_api_unlock_fv2");
    tmp.imagePath = writeImage(c.img, "byteback_api_unlock_fv2");
    EXPECT_EQ(bb_detect_encryption(tmp.imagePath.c_str()), BB_ENCRYPTION_FILEVAULT2);

    QueryProbe probe;
    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 1;
    opts.db_path = tmp.dbPath.c_str();
    opts.unlock_kind = BB_UNLOCK_FILEVAULT2_PASSWORD;
    opts.unlock_secret = c.password.c_str();
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ParkedScanGuard guard{probe, session};
    ASSERT_EQ(bb_scan_start(session, noopProgress, queryResults, queryEvents, &probe), 0)
        << bb_last_error();
    ASSERT_TRUE(waitForCounterAtLeast(probe.terminal, 1, 30000)) << "scan never finished";

    std::vector<bb_file_entry> rows;
    uint32_t generation = 0;
    walkPages(session, 64, rows, generation);
    bool sawHello = false;
    for (const auto& row : rows) {
        if (std::string(row.name) == "hello.txt") sawHello = true;
    }
    EXPECT_TRUE(sawHello) << "the decrypted catalog must surface hello.txt";
}

TEST(ApiUnlock, FileVault2WrongPasswordIsRefusedAtStart) {
    apfsfv2::EncContainer c = apfsfv2::buildEncryptedContainer();
    ApiScanTemp tmp("byteback_api_unlock_fv2_wrong");
    tmp.imagePath = writeImage(c.img, "byteback_api_unlock_fv2_wrong");
    QueryProbe probe;
    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 1;
    opts.db_path = tmp.dbPath.c_str();
    opts.unlock_kind = BB_UNLOCK_FILEVAULT2_PASSWORD;
    opts.unlock_secret = "wrong-password";
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ParkedScanGuard guard{probe, session};
    EXPECT_EQ(bb_scan_start(session, noopProgress, queryResults, queryEvents, &probe), -1);
    EXPECT_NE(std::string(bb_last_error()).find("could not unlock"), std::string::npos) << bb_last_error();
    EXPECT_EQ(probe.terminal.load(), 0) << "a refused unlock must not start a scan";
}

TEST(ApiUnlock, UnencryptedApfsDoesNotDetectFileVault2) {
    auto fatVol = byteback::testfix::buildFat16Volume();
    ApiScanTemp tmp("byteback_api_detect_fv2_neg");
    tmp.imagePath = writeImage(fatVol, "byteback_api_detect_fv2_neg");
    EXPECT_EQ(bb_detect_encryption(tmp.imagePath.c_str()), BB_ENCRYPTION_NONE);
}

TEST(ApiUnlock, WrongPassphraseIsRefusedAtStart) {
    ApiScanTemp tmp("byteback_api_unlock_wrong");
    auto fatVol = byteback::testfix::buildFat16Volume();
    tmp.imagePath = writeImage(byteback::wrapLuks1(fatVol, "correct horse"), "byteback_api_unlock_wrong");
    QueryProbe probe;
    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 1;
    opts.db_path = tmp.dbPath.c_str();
    opts.unlock_kind = BB_UNLOCK_LUKS1;
    opts.unlock_secret = "wrong horse";
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ParkedScanGuard guard{probe, session};
    EXPECT_EQ(bb_scan_start(session, noopProgress, queryResults, queryEvents, &probe), -1);
    EXPECT_NE(std::string(bb_last_error()).find("could not unlock"), std::string::npos) << bb_last_error();
    EXPECT_EQ(probe.terminal.load(), 0) << "a refused unlock must not start a scan";
}

namespace {
// Stamps a marker into a sector of the image. Carving reads raw sectors, so the
// marker is found by the content search as text inside a carved file.
std::string writeMarkerFixture(const std::string& stem, const std::string& marker) {
    auto fatVol = byteback::testfix::buildFat16Volume();
    auto disk = byteback::testfix::buildMbrDiskWithFatPartition(fatVol, 2048);
    const auto png = byteback::testfix::buildMinimalValidPng();
    const size_t sector = 3000;
    std::memcpy(disk.data() + (2048 + sector) * size_t{512}, png.data(), png.size());
    std::memcpy(disk.data() + (2048 + sector) * size_t{512} + png.size(), marker.data(), marker.size());
    return writeImage(disk, stem);
}

struct PartitionsSeen {
    std::vector<bb_partition_info> parts;
};
void collectPartition(const bb_partition_info* part, void* user) {
    static_cast<PartitionsSeen*>(user)->parts.push_back(*part);
}
} // namespace

TEST(ApiExpert, ListsMbrPartitionsOfAnImage) {
    const auto fatVol = byteback::testfix::buildFat16Volume();
    const std::string path = writeImage(byteback::testfix::buildMbrDiskWithFatPartition(fatVol, 2048),
                                        "byteback_api_partitions");
    PartitionsSeen seen;
    ASSERT_EQ(bb_list_partitions(path.c_str(), collectPartition, &seen), 1) << bb_last_error();
    ASSERT_EQ(seen.parts.size(), 1u);
    EXPECT_EQ(seen.parts[0].index, 0);
    EXPECT_EQ(seen.parts[0].start_sector, 2048u);
    EXPECT_EQ(seen.parts[0].size_sectors, fatVol.size() / 512);
    EXPECT_NE(std::string(seen.parts[0].type), "");
    EXPECT_EQ(bb_list_partitions(nullptr, collectPartition, &seen), -1);
}

namespace {
struct ContentHits {
    std::vector<std::string> names;
};
void collectContentHit(const bb_file_entry* entry, void* user) {
    static_cast<ContentHits*>(user)->names.push_back(entry->name);
}
} // namespace

TEST(ApiExpert, ContentSearchFindsMarkerAfterScan) {
    ApiScanTemp tmp("byteback_api_content");
    tmp.imagePath = writeMarkerFixture("byteback_api_content", "ZEBRA-MARKER-7431");
    QueryProbe probe;
    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 1;
    opts.db_path = tmp.dbPath.c_str();
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ParkedScanGuard guard{probe, session};
    EXPECT_EQ(bb_content_search(session, "ZEBRA-MARKER-7431", 0, nullptr, collectContentHit, nullptr), -1);
    EXPECT_NE(std::string(bb_last_error()).find("finish the scan"), std::string::npos) << bb_last_error();
    ASSERT_EQ(bb_scan_start(session, noopProgress, queryResults, queryEvents, &probe), 0)
        << bb_last_error();
    ASSERT_TRUE(waitForCounterAtLeast(probe.terminal, 1, 30000)) << "scan never finished";

    ContentHits hits;
    const int literal = bb_content_search(session, "zebra-marker-7431", 0, nullptr, collectContentHit, &hits);
    ASSERT_GE(literal, 1) << bb_last_error();
    EXPECT_EQ(static_cast<size_t>(literal), hits.names.size());
    const int regex = bb_content_search(session, "ZEBRA-MARKER-[0-9]+", 1, nullptr, collectContentHit, &hits);
    EXPECT_GE(regex, 1) << bb_last_error();
    EXPECT_EQ(bb_content_search(session, "(a+)+b", 1, nullptr, collectContentHit, &hits), -1);
    EXPECT_EQ(bb_content_search(session, nullptr, 0, nullptr, collectContentHit, &hits), -1);
}

namespace {
int stopAtFirstStep(uint64_t, uint64_t, void*) { return 0; }

std::vector<uint8_t> readAllBytes(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    return std::vector<uint8_t>(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}
} // namespace

TEST(ApiExpert, ImageCopiesASourceToANewFile) {
    namespace fs = std::filesystem;
    const auto fatVol = byteback::testfix::buildFat16Volume();
    const std::string source = writeImage(fatVol, "byteback_api_image_src");
    const std::string dest = (fs::path(source).parent_path() / "byteback_api_image_out.bin").string();
    std::error_code ec;
    fs::remove(dest, ec);

    bb_image_job* job = bb_image_start(source.c_str(), dest.c_str(), BB_IMAGE_RAW, nullptr, nullptr);
    ASSERT_NE(job, nullptr) << bb_last_error();
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    while (bb_image_state(job) == BB_IMAGE_RUNNING && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    EXPECT_EQ(bb_image_state(job), BB_IMAGE_COMPLETE);
    char md5[64] = {};
    EXPECT_EQ(bb_image_md5(job, md5, sizeof(md5)), 32) << "a completed run reports its MD5";
    EXPECT_EQ(std::string(md5).find_first_not_of("0123456789abcdef"), std::string::npos) << md5;
    bb_image_destroy(job);

    EXPECT_EQ(readAllBytes(dest), readAllBytes(source)) << "the image is not byte-identical to the source";
    EXPECT_FALSE(fs::exists(dest + ".part")) << "a completed run must not leave its temporary file";

    EXPECT_EQ(bb_image_start(source.c_str(), dest.c_str(), BB_IMAGE_RAW, nullptr, nullptr), nullptr);
    EXPECT_NE(std::string(bb_last_error()).find("already exists"), std::string::npos) << bb_last_error();
    EXPECT_EQ(bb_image_start(source.c_str(), (fs::path(source).parent_path() / "no-such-folder" / "x.bin").string().c_str(),
                             BB_IMAGE_RAW, nullptr, nullptr),
              nullptr);
    EXPECT_EQ(bb_image_start(nullptr, dest.c_str(), BB_IMAGE_RAW, nullptr, nullptr), nullptr);
    EXPECT_EQ(bb_image_start(source.c_str(), dest.c_str(), 99, nullptr, nullptr), nullptr);
    fs::remove(dest, ec);
}

TEST(ApiExpert, ImageV2MultipassProducesByteExactImage) {
    namespace fs = std::filesystem;
    const auto fatVol = byteback::testfix::buildFat16Volume();
    const std::string source = writeImage(fatVol, "byteback_api_image_v2_src");
    const std::string dest = (fs::path(source).parent_path() / "byteback_api_image_v2_out.bin").string();
    const std::string map = dest + ".map";
    std::error_code ec;
    fs::remove(dest, ec);
    fs::remove(map, ec);
    fs::remove(dest + ".part", ec);

    bb_image_options_v2 opts{};
    opts.format = BB_IMAGE_RAW;
    opts.allow_resume = 1;
    opts.reverse_pass = 0;
    opts.max_retries = 1;
    opts.read_timeout_ms = 0;
    opts.mapfile_path[0] = '\0';

    bb_image_job* job = bb_image_start_v2(source.c_str(), dest.c_str(), &opts, nullptr, nullptr);
    ASSERT_NE(job, nullptr) << bb_last_error();
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    while (bb_image_state(job) == BB_IMAGE_RUNNING && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    ASSERT_EQ(bb_image_state(job), BB_IMAGE_COMPLETE) << "multipass run did not complete";

    char sha[80] = {};
    EXPECT_EQ(bb_image_sha256(job, sha, sizeof(sha)), 64) << "completed multipass reports SHA-256";

    // The heatmap summary is unavailable after completion (rescue ended).
    uint8_t buckets[16] = {};
    char phase[32] = {};
    uint64_t speed = 0, fin = 0, tot = 0;
    EXPECT_EQ(bb_image_map_summary(job, buckets, 16, phase, sizeof(phase), &speed, &fin, &tot), -1)
        << "finished jobs expose no live snapshot";

    bb_image_destroy(job);
    EXPECT_EQ(readAllBytes(dest), readAllBytes(source)) << "multipass image not byte-identical";
    EXPECT_TRUE(fs::exists(map)) << "ddrescue-compatible mapfile must persist";
    EXPECT_FALSE(fs::exists(dest + ".part"));

    fs::remove(dest, ec);
    fs::remove(map, ec);
}

TEST(ApiExpert, ImageStopLeavesNoFinalFile) {
    namespace fs = std::filesystem;
    const auto fatVol = byteback::testfix::buildFat16Volume();
    const std::string source = writeImage(fatVol, "byteback_api_image_stop_src");
    const std::string dest = (fs::path(source).parent_path() / "byteback_api_image_stop_out.bin").string();
    std::error_code ec;
    fs::remove(dest, ec);

    bb_image_job* job = bb_image_start(source.c_str(), dest.c_str(), BB_IMAGE_RAW, nullptr, nullptr);
    ASSERT_NE(job, nullptr) << bb_last_error();
    bb_image_stop(job);
    bb_image_destroy(job);
    EXPECT_FALSE(fs::exists(dest)) << "a stopped run must not publish the destination file";
    fs::remove(dest + ".part", ec);
    fs::remove(dest + ".part.json", ec);
}

TEST(ApiExpert, LostPartitionSearchFindsTablelessVolume) {
    const auto fatVol = byteback::testfix::buildFat16Volume();
    auto disk = byteback::testfix::buildMbrDiskWithFatPartition(fatVol, 2048);
    std::memset(disk.data() + 446, 0, 64); // erase the four MBR partition entries
    const std::string path = writeImage(disk, "byteback_api_lost");
    PartitionsSeen table;
    EXPECT_EQ(bb_list_partitions(path.c_str(), collectPartition, &table), 0) << bb_last_error();
    PartitionsSeen lost;
    ASSERT_GE(bb_find_lost_partitions(path.c_str(), 0, nullptr, collectPartition, &lost), 1)
        << bb_last_error();
    EXPECT_EQ(lost.parts[0].start_sector, 2048u);
    PartitionsSeen stopped;
    EXPECT_EQ(bb_find_lost_partitions(path.c_str(), 0, stopAtFirstStep, collectPartition, &stopped), -2);
    EXPECT_TRUE(stopped.parts.empty()) << "a stopped search must not report partitions";
    EXPECT_NE(std::string(bb_last_error()).find("stopped"), std::string::npos) << bb_last_error();
    EXPECT_EQ(bb_find_lost_partitions(nullptr, 0, nullptr, collectPartition, &lost), -1);
}

namespace {
// The FAT fixture with deterministic noise after its metadata. Zero-filled members
// make every stripe size look consistent, so layout detection needs real content.
std::vector<uint8_t> raidTestVolume() {
    auto volume = byteback::testfix::buildFat16Volume();
    uint32_t x = 0x9E3779B9u;
    for (size_t i = 128 * 1024; i < volume.size(); ++i) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        volume[i] = static_cast<uint8_t>(x);
    }
    return volume;
}

// RAID5 over three images with 64 KiB blocks, written with the engine's own layout
// functions. The engine never emits RAID0 without metadata, so parity is what makes
// the set detectable.
std::vector<std::string> writeRaid5Members(const std::vector<uint8_t>& volume, const std::string& stem) {
    constexpr size_t kBlock = 64 * 1024;
    constexpr uint32_t kDisks = 3;
    const auto algo = byteback::raid_layout::Raid5Algorithm::LeftAsymmetric;
    const size_t dataBlocks = (volume.size() + kBlock - 1) / kBlock;
    const size_t stripes = (dataBlocks + kDisks - 2) / (kDisks - 1);
    std::vector<std::vector<uint8_t>> disks(kDisks, std::vector<uint8_t>(stripes * kBlock, 0));
    for (size_t stripe = 0; stripe < stripes; ++stripe) {
        std::vector<uint8_t> parity(kBlock, 0);
        for (uint32_t inStripe = 0; inStripe < kDisks - 1; ++inStripe) {
            const size_t block = stripe * (kDisks - 1) + inStripe;
            std::vector<uint8_t> data(kBlock, 0);
            if (block < dataBlocks) {
                const size_t off = block * kBlock;
                std::memcpy(data.data(), volume.data() + off, std::min(kBlock, volume.size() - off));
            }
            std::memcpy(disks[byteback::raid_layout::raid5DataDisk(stripe, inStripe, kDisks, algo)].data() +
                            stripe * kBlock,
                        data.data(), kBlock);
            for (size_t i = 0; i < kBlock; ++i) parity[i] ^= data[i];
        }
        std::memcpy(disks[byteback::raid_layout::raid5ParityDisk(stripe, kDisks, algo)].data() + stripe * kBlock,
                    parity.data(), kBlock);
    }
    std::vector<std::string> paths;
    for (size_t d = 0; d < kDisks; ++d) paths.push_back(writeImage(disks[d], stem + "_d" + std::to_string(d)));
    return paths;
}

// Scans the RAID set and reports whether the FAT root entry TEST.TXT is found.
bool raidScanFindsTestTxt(const std::string& source, const std::string& stem) {
    ApiScanTemp tmp(stem);
    QueryProbe probe;
    bb_scan_options opts{};
    opts.source_id = source.c_str();
    opts.deep = 0;
    opts.db_path = tmp.dbPath.c_str();
    bb_scan_session* session = bb_scan_create(&opts);
    EXPECT_NE(session, nullptr) << bb_last_error();
    if (!session) return false;
    ParkedScanGuard guard{probe, session};
    EXPECT_EQ(bb_scan_start(session, noopProgress, queryResults, queryEvents, &probe), 0) << bb_last_error();
    EXPECT_TRUE(waitForCounterAtLeast(probe.terminal, 1, 30000)) << "scan never finished";
    std::vector<bb_file_entry> rows;
    uint32_t generation = 0;
    walkPages(session, 64, rows, generation);
    for (const auto& row : rows) {
        if (std::string(row.name) == "TEST.TXT") return true;
    }
    return false;
}
} // namespace

namespace {
uint64_t namedFileId(bb_scan_session* session, const char* name) {
    std::vector<bb_file_entry> rows;
    uint32_t generation = 0;
    walkPages(session, 64, rows, generation);
    for (const auto& row : rows) {
        if (std::string(row.name) == name) return row.file_id;
    }
    return 0;
}

// First bytes of a named file from a finished session; empty when absent or unreadable.
std::vector<uint8_t> namedFilePrefix(bb_scan_session* session, const char* name) {
    const uint64_t id = namedFileId(session, name);
    if (id == 0) return {};
    std::vector<uint8_t> buf(64 * 1024);
    const int n = bb_read_prefix(session, id, buf.data(), static_cast<uint32_t>(buf.size()));
    if (n < 0) return {};
    buf.resize(static_cast<size_t>(n));
    return buf;
}

struct RecoverSeen {
    bool finished = false;
    int recovered = 0;
    int lastStatus = -1;
    std::string path;
};
void collectRecovered(const bb_recover_result* result, void* user) {
    auto* seen = static_cast<RecoverSeen*>(user);
    seen->lastStatus = static_cast<int>(result->status);
    if (result->status == BB_RECOVER_OK) {
        ++seen->recovered;
        seen->path = result->path;
    }
}
void recoverProgressDone(uint32_t done, uint32_t total, void* user) {
    static_cast<RecoverSeen*>(user)->finished = total > 0 && done >= total;
}
} // namespace

TEST(ApiExpert, ContentSearchStopsWhenProgressReturnsZero) {
    ApiScanTemp tmp("byteback_api_content_stop");
    tmp.imagePath = writeMarkerFixture("byteback_api_content_stop", "ZEBRA-MARKER-7431");
    QueryProbe probe;
    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 1;
    opts.db_path = tmp.dbPath.c_str();
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ParkedScanGuard guard{probe, session};
    ASSERT_EQ(bb_scan_start(session, noopProgress, queryResults, queryEvents, &probe), 0) << bb_last_error();
    ASSERT_TRUE(waitForCounterAtLeast(probe.terminal, 1, 30000)) << "scan never finished";
    ContentHits hits;
    EXPECT_EQ(bb_content_search(session, "ZEBRA-MARKER-7431", 0, stopAtFirstStep, collectContentHit, &hits), -2)
        << bb_last_error();
    EXPECT_NE(std::string(bb_last_error()).find("stopped"), std::string::npos) << bb_last_error();
}

TEST(ApiRaid, RaidSetPreviewsRecoversAndImagesAsOneVolume) {
    namespace fs = std::filesystem;
    const auto volume = raidTestVolume();
    const auto m = writeRaid5Members(volume, "byteback_api_raid_read");
    const std::string set = "raid:level=2;stripe=65536;offset=0;algorithm=0;order=0,1,2|" +
                            m[0] + "|" + m[1] + "|" + m[2];
    const std::string plain = writeImage(volume, "byteback_api_raid_plain");

    std::vector<uint8_t> plainBytes;
    {
        ApiScanTemp tmp("byteback_api_raid_plain_db");
        QueryProbe probe;
        bb_scan_options opts{};
        opts.source_id = plain.c_str();
        opts.deep = 0;
        opts.db_path = tmp.dbPath.c_str();
        bb_scan_session* session = bb_scan_create(&opts);
        ASSERT_NE(session, nullptr) << bb_last_error();
        ParkedScanGuard guard{probe, session};
        ASSERT_EQ(bb_scan_start(session, noopProgress, queryResults, queryEvents, &probe), 0) << bb_last_error();
        ASSERT_TRUE(waitForCounterAtLeast(probe.terminal, 1, 30000)) << "scan never finished";
        plainBytes = namedFilePrefix(session, "TEST.TXT");
    }
    ASSERT_FALSE(plainBytes.empty()) << "the plain volume has no readable TEST.TXT";

    ApiScanTemp tmp("byteback_api_raid_read_db");
    QueryProbe probe;
    bb_scan_options opts{};
    opts.source_id = set.c_str();
    opts.deep = 0;
    opts.db_path = tmp.dbPath.c_str();
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ParkedScanGuard guard{probe, session};
    ASSERT_EQ(bb_scan_start(session, noopProgress, queryResults, queryEvents, &probe), 0) << bb_last_error();
    ASSERT_TRUE(waitForCounterAtLeast(probe.terminal, 1, 30000)) << "scan never finished";
    EXPECT_EQ(namedFilePrefix(session, "TEST.TXT"), plainBytes) << "the set reads TEST.TXT differently from the volume";

    const fs::path out = fs::temp_directory_path() / "byteback_api_raid_recover";
    std::error_code ec;
    fs::remove_all(out, ec);
    fs::create_directories(out);
    const uint64_t ids[1] = {namedFileId(session, "TEST.TXT")};
    ASSERT_NE(ids[0], 0u);
    RecoverSeen seen;
    ASSERT_EQ(bb_recover_files(session, ids, 1, out.string().c_str(), recoverProgressDone, collectRecovered, &seen), 0)
        << bb_last_error();
    for (int i = 0; i < 600 && !seen.finished; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(50));
    ASSERT_TRUE(seen.finished) << "recovery did not finish";
    EXPECT_EQ(seen.recovered, 1) << "last status " << seen.lastStatus << " (0 is recovered)";
    EXPECT_EQ(readAllBytes(seen.path), plainBytes) << "the recovered file differs from the volume's file";
    fs::remove_all(out, ec);

    const std::string dest = (fs::temp_directory_path() / "byteback_api_raid_image.bin").string();
    fs::remove(dest, ec);
    bb_image_job* job = bb_image_start(set.c_str(), dest.c_str(), BB_IMAGE_RAW, nullptr, nullptr);
    ASSERT_NE(job, nullptr) << bb_last_error();
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(60);
    while (bb_image_state(job) == BB_IMAGE_RUNNING && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    EXPECT_EQ(bb_image_state(job), BB_IMAGE_COMPLETE);
    bb_image_destroy(job);
    const auto image = readAllBytes(dest);
    auto expected = volume;
    expected.resize(2 * fs::file_size(m[0]), 0);
    EXPECT_TRUE(image == expected) << "assembled bytes differ from the source volume";
    fs::remove(dest, ec);
}

TEST(ApiRaid, ParityGuessNeedsExplicitLayoutAndMemberOrder) {
    const auto volume = raidTestVolume();
    const auto m = writeRaid5Members(volume, "byteback_api_raid_scan");
    const char* members[] = {m[0].c_str(), m[1].c_str(), m[2].c_str()};
    bb_raid_layout_report report{};
    ASSERT_EQ(bb_raid_detect_ex(members, 3, &report), 0) << bb_last_error();
    ASSERT_EQ(report.best.valid, 1);
    EXPECT_EQ(report.manual_required, 1);
    EXPECT_GE(report.stripe_candidate_count, 2);

    const std::string list = m[1] + "|" + m[2] + "|" + m[0];
    const std::string automatic = "raid:" + list;
    PartitionsSeen seen;
    EXPECT_EQ(bb_list_partitions(automatic.c_str(), collectPartition, &seen), -1);
    EXPECT_NE(std::string(bb_last_error()).find("manual RAID layout"), std::string::npos);
    const std::string prefix = "raid:level=2;stripe=65536;offset=0;algorithm=0;order=";
    EXPECT_TRUE(raidScanFindsTestTxt(prefix + "2,0,1|" + list, "byteback_api_raid_rot"));
    EXPECT_EQ(bb_list_partitions((prefix + "2,0,0|" + list).c_str(), collectPartition, &seen), -1);
}

TEST(ApiRaid, RaidSourcesAreScanOnlyAndMembersAreChecked) {
    const auto m = writeRaid5Members(byteback::testfix::buildFat16Volume(), "byteback_api_raid_refuse");
    const std::string set = "raid:level=2;stripe=65536;offset=0;algorithm=0;order=0,1,2|" +
                            m[0] + "|" + m[1] + "|" + m[2];
    PartitionsSeen seen;
    EXPECT_GE(bb_list_partitions(set.c_str(), collectPartition, &seen), 0) << bb_last_error();
    EXPECT_EQ(bb_detect_encryption(set.c_str()), BB_ENCRYPTION_NONE) << bb_last_error();

    ApiScanTemp tmp("byteback_api_raid_refuse_db");
    bb_scan_options opts{};
    opts.db_path = tmp.dbPath.c_str();
    opts.deep = 0;
    const std::string single = "raid:" + m[0];
    opts.source_id = single.c_str();
    EXPECT_EQ(bb_scan_create(&opts), nullptr);
    EXPECT_NE(std::string(bb_last_error()).find("2 to 64"), std::string::npos) << bb_last_error();

    // Non-existent physical drive member fails cleanly at open time (live physical drives are allowed).
    const std::string drive = "raid:\\\\.\\PhysicalDrive99|" + m[1] + "|" + m[2];
    opts.source_id = drive.c_str();
    EXPECT_EQ(bb_scan_create(&opts), nullptr);
    EXPECT_NE(std::string(bb_last_error()).find("cannot open RAID member"), std::string::npos) << bb_last_error();

    // RAID sources now support unlock (BitLocker/LUKS/VeraCrypt inside RAID):
    // bb_scan_create accepts the session, while bb_scan_start rejects a wrong secret.
    opts.source_id = set.c_str();
    opts.unlock_kind = BB_UNLOCK_LUKS1;
    opts.unlock_secret = "passphrase";
    bb_scan_session* raidUnlock = bb_scan_create(&opts);
    ASSERT_NE(raidUnlock, nullptr) << bb_last_error();
    EXPECT_EQ(bb_scan_start(raidUnlock, nullptr, nullptr, nullptr, nullptr), -1);
    EXPECT_NE(std::string(bb_last_error()).find("could not unlock"), std::string::npos) << bb_last_error();
    bb_scan_destroy(raidUnlock);
}

TEST(ApiExpert, RaidDetectRejectsBadMemberSets) {
    const std::string one = writeImage(byteback::testfix::buildFat16Volume(), "byteback_api_raid_one");
    const std::string small = writeImage(std::vector<uint8_t>(64 * 1024, 0), "byteback_api_raid_small");
    const std::string big = writeImage(std::vector<uint8_t>(128 * 1024, 0), "byteback_api_raid_big");
    bb_raid_info info{};
    const char* single[] = {one.c_str()};
    EXPECT_EQ(bb_raid_detect(single, 1, &info), -1);
    EXPECT_NE(std::string(bb_last_error()).find("2 to 16"), std::string::npos) << bb_last_error();
    const char* uneven[] = {small.c_str(), big.c_str()};
    EXPECT_EQ(bb_raid_detect(uneven, 2, &info), -1);
    EXPECT_NE(std::string(bb_last_error()).find("differ in size"), std::string::npos) << bb_last_error();
    EXPECT_EQ(bb_raid_detect(nullptr, 2, &info), -1);
}

TEST(ApiExpert, RaidDetectRunsOnEqualMembersWithoutAssembling) {
    const auto disks = byteback::testfix::buildRaid0MemberDisks();
    const std::string a = writeImage(disks.first, "byteback_api_raid_a");
    const std::string b = writeImage(disks.second, "byteback_api_raid_b");
    bb_raid_info info{};
    const char* members[] = {a.c_str(), b.c_str()};
    ASSERT_EQ(bb_raid_detect(members, 2, &info), 0) << bb_last_error();
    EXPECT_EQ(info.member_count, 2);
    EXPECT_GE(info.member_order[0], 0);
    EXPECT_LT(info.member_order[0], 2);
    EXPECT_GE(info.member_order[1], 0);
    EXPECT_LT(info.member_order[1], 2);
}

TEST(ApiExpert, DriveHealthRefusesAnImage) {
    const std::string path = writeImage(byteback::testfix::buildFat16Volume(), "byteback_api_health");
    bb_drive_health_info info{};
    EXPECT_EQ(bb_drive_health(path.c_str(), &info), -1);
    EXPECT_NE(std::string(bb_last_error()).find("SMART"), std::string::npos) << bb_last_error();
    EXPECT_EQ(bb_drive_health(nullptr, &info), -1);
}

TEST(ApiExpert, PrefixReturnsUndecodedFileBytes) {
    ApiScanTemp tmp("byteback_api_expert_prefix");
    tmp.imagePath = writeQueryFixture("byteback_api_expert_prefix");
    QueryProbe probe;
    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 1;
    opts.db_path = tmp.dbPath.c_str();
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ParkedScanGuard guard{probe, session};
    ASSERT_EQ(bb_scan_start(session, noopProgress, queryResults, queryEvents, &probe), 0)
        << bb_last_error();
    ASSERT_TRUE(waitForCounterAtLeast(probe.terminal, 1, 30000)) << "scan never finished";

    std::vector<bb_file_entry> rows;
    uint32_t generation = 0;
    walkPages(session, 64, rows, generation);
    uint64_t pngId = 0;
    for (const auto& row : rows) {
        const std::string name(row.name);
        if (name.size() > 4 && name.compare(name.size() - 4, 4, ".png") == 0) pngId = row.file_id;
    }
    ASSERT_NE(pngId, 0u) << "carved PNG is not in the scan results";

    std::vector<uint8_t> buf(64 * 1024);
    const int n = bb_read_prefix(session, pngId, buf.data(), static_cast<uint32_t>(buf.size()));
    ASSERT_GT(n, 0) << bb_last_error();
    ASSERT_GE(n, 4);
    EXPECT_EQ(buf[0], 0x89);
    EXPECT_EQ(buf[1], 'P');
    EXPECT_EQ(buf[2], 'N');
    EXPECT_EQ(buf[3], 'G');
    EXPECT_EQ(bb_read_prefix(session, pngId, buf.data(), 1024), -1);
    EXPECT_NE(std::string(bb_last_error()).find("smaller than the preview prefix"), std::string::npos);
}

TEST(ApiExpert, AuditLogVerifiesAfterScan) {
    ApiScanTemp tmp("byteback_api_expert_audit");
    tmp.imagePath = writeQueryFixture("byteback_api_expert_audit");
    QueryProbe probe;
    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 1;
    opts.db_path = tmp.dbPath.c_str();
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ParkedScanGuard guard{probe, session};
    ASSERT_EQ(bb_scan_start(session, noopProgress, queryResults, queryEvents, &probe), 0)
        << bb_last_error();
    ASSERT_TRUE(waitForCounterAtLeast(probe.terminal, 1, 30000)) << "scan never finished";

    bb_audit_result result{};
    ASSERT_EQ(bb_audit_verify(session, &result), 0) << bb_last_error();
    EXPECT_EQ(result.ok, 1) << result.detail;
    EXPECT_GE(result.entries, 2) << "a scan writes at least its start and end records";
    EXPECT_EQ(result.broken_at, 0);
    EXPECT_STREQ(result.detail, "ok");
    EXPECT_EQ(bb_audit_verify(nullptr, &result), -1);
}

TEST(ApiQuery, NoScanDbReturnsErrorWithoutCreatingFile) {
    ApiScanTemp tmp("byteback_api_query_nodb");
    tmp.imagePath = writeQueryFixture("byteback_api_query_nodb");
    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 0;
    opts.db_path = tmp.dbPath.c_str();
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();

    // Before bb_scan_start the session has no scan bound to query.
    std::vector<bb_file_entry> page(2);
    uint32_t n = 0;
    uint32_t gen = 0;
    EXPECT_LT(bb_query_files(session, 0, 2, page.data(), &n, &gen), 0);
    EXPECT_NE(std::string(bb_last_error()).find("no scan"), std::string::npos)
        << bb_last_error();

    // A scan that ran and then lost its database file: the query must fail
    // and must not recreate an empty database at that path.
    QueryProbe probe;
    ASSERT_EQ(bb_scan_start(session, nullptr, queryResults, queryEvents, &probe), 0)
        << bb_last_error();
    ASSERT_TRUE(waitForCounterAtLeast(probe.terminal, 1, 30000))
        << "scan never reached a terminal event";
    session->store.close();
    std::error_code ec;
    for (const char* suffix : {"", "-wal", "-shm"})
        std::filesystem::remove(tmp.dbPath + suffix, ec);
    ASSERT_FALSE(std::filesystem::exists(tmp.dbPath)) << "test could not remove the scan db";
    EXPECT_LT(bb_query_files(session, 0, 2, page.data(), &n, &gen), 0);
    EXPECT_FALSE(std::filesystem::exists(tmp.dbPath)) << "query recreated the scan database";
    bb_scan_destroy(session);
}

TEST(ApiQuery, RetryBranchServesTheSettledGeneration) {
    ApiScanTemp tmp("byteback_api_query_retry");
    tmp.imagePath = writeQueryFixture("byteback_api_query_retry");
    QueryProbe probe;
    bb_scan_options opts{};
    opts.source_id = tmp.imagePath.c_str();
    opts.deep = 1;
    opts.db_path = tmp.dbPath.c_str();
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ASSERT_EQ(bb_scan_start(session, nullptr, queryResults, queryEvents, &probe), 0)
        << bb_last_error();
    ASSERT_TRUE(waitForCounterAtLeast(probe.terminal, 1, 30000))
        << "scan never reached a terminal event";

    // The first walk also opens session->queryDb, which the hook needs.
    std::vector<bb_file_entry> before;
    uint32_t genBefore = 99;
    walkPages(session, 8, before, genBefore);
    ASSERT_FALSE(before.empty()) << "fixture produced no rows";

    std::vector<bb_file_entry> page(8);
    uint32_t n = 0;
    uint32_t gen = 0;

    // Case 1: the generation moves once mid-read. The first attempt is
    // discarded; the retry returns the same rows under the new generation.
    RetryHook bump{session};
    bump.armed.store(true);
    setRetryHook(session, &bump);
    const int rcBump = bb_query_files(session, 0, 8, page.data(), &n, &gen);
    setRetryHook(session, nullptr);
    EXPECT_FALSE(bump.armed.load()) << "progress handler never fired: retry not reached";
    ASSERT_EQ(rcBump, 0) << bb_last_error();
    EXPECT_EQ(gen, genBefore + 1);
    ASSERT_EQ(static_cast<size_t>(n), before.size());
    for (uint32_t i = 0; i < n; ++i) expectSameEntry(page[i], before[i]);

    // Case 2: RESET lands mid-read (rows cleared, then the bump). The retry
    // must read the cleared generation: no rows, the next generation.
    RetryHook reset{session};
    reset.clearRows = true;
    reset.armed.store(true);
    setRetryHook(session, &reset);
    const int rcReset = bb_query_files(session, 0, 8, page.data(), &n, &gen);
    setRetryHook(session, nullptr);
    EXPECT_FALSE(reset.armed.load()) << "progress handler never fired: retry not reached";
    EXPECT_TRUE(reset.clearOk) << "hook could not clear the rows";
    ASSERT_EQ(rcReset, 0) << bb_last_error();
    EXPECT_EQ(gen, genBefore + 2);
    EXPECT_EQ(n, 0u) << "retry returned rows from the cleared generation";

    // Case 3: the generation moves on every attempt. The retries run out and
    // the call fails with the documented error.
    RetryHook churn{session};
    churn.bumpAlways = true;
    setRetryHook(session, &churn);
    const int rcChurn = bb_query_files(session, 0, 8, page.data(), &n, &gen);
    setRetryHook(session, nullptr);
    EXPECT_LT(rcChurn, 0) << "a generation that never settles must fail";
    EXPECT_NE(std::string(bb_last_error()).find("retry"), std::string::npos) << bb_last_error();
    bb_scan_destroy(session);
}

TEST(ApiQuery, ExtendedQueryFiltersSortCountsAndIds) {
    ApiScanTemp tmp("byteback_api_query_ex");
    const std::string img = writeImage(byteback::testfix::buildFat16Volume(), "byteback_api_query_ex");
    bb_scan_options opts{};
    opts.source_id = img.c_str();
    opts.deep = 0;
    opts.db_path = tmp.dbPath.c_str();
    bb_scan_session* session = bb_scan_create(&opts);
    ASSERT_NE(session, nullptr) << bb_last_error();

    std::atomic<bool> done{false};
    auto onEv = [](bb_scan_event_kind k, const char*, void* u) {
        if (k == BB_SCAN_EVENT_COMPLETED || k == BB_SCAN_EVENT_STOPPED || k == BB_SCAN_EVENT_FAILED) {
            static_cast<std::atomic<bool>*>(u)->store(true);
        }
    };
    ASSERT_EQ(bb_scan_start(session, nullptr, nullptr, onEv, &done), 0) << bb_last_error();
    for (int i = 0; i < 300 && !done.load(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    ASSERT_TRUE(done.load());

    // Clear fixture rows and insert a known matrix covering categories, statuses, sizes, dates and wildcards.
    ASSERT_TRUE(session->store.clearScanRecords(session->scanId));
    std::vector<byteback::FileRecord> rows;
    auto mk = [](const char* name, const char* path, const char* ext, const char* cat,
                 const char* src, int status, uint64_t sz, int conf, int64_t mtime) {
        byteback::FileRecord r;
        r.name = name;
        r.path = path;
        r.extension = ext;
        r.category = cat;
        r.source = src;
        r.status = status;
        r.sizeBytes = sz;
        r.confidence = conf;
        r.createdAt = mtime;
        r.modifiedAt = mtime;
        return r;
    };
    rows.push_back(mk("photo_100%.jpg", "/DCIM/photo_100%.jpg", "jpg", "Image", "ntfs_mft", 0, 5000, 92, 1700000300));
    rows.push_back(mk("report.pdf", "/Docs/report.pdf", "pdf", "Document", "ntfs_mft", 1, 2000, 88, 1700000100));
    rows.push_back(mk("carved_01.jpg", "/Carved/carved_01.jpg", "jpg", "Image", "carver_jpg", 0, 9000, 70, 1700000200));
    rows.push_back(mk("notes.bin", "/Misc/notes.bin", "bin", "File", "fat_dir", 0, 100, 40, 1700000050));
    rows.push_back(mk("dup.jpg", "/Carved/dup.jpg", "jpg", "Image", "carver_duplicate", 0, 9000, 70, 1700000200));
    rows.push_back(mk("sentinel", "/probe-unread/", "", "File", "probe_unread", 0, 0, 0, 0));
    ASSERT_TRUE(session->store.insertFilesBatch(session->scanId, rows));

    bb_category_counts counts{};
    uint32_t gen = 99;
    ASSERT_EQ(bb_query_category_counts(session, &counts, &gen), 0) << bb_last_error();
    EXPECT_EQ(counts.total, 4u);
    EXPECT_EQ(counts.image, 2u);
    EXPECT_EQ(counts.document, 1u);
    EXPECT_EQ(counts.other, 1u);
    EXPECT_EQ(counts.deleted_count, 2u);
    EXPECT_EQ(counts.existing_count, 1u);
    EXPECT_EQ(counts.reconstructed_count, 1u);

    // Filter by status = RECONSTRUCTED
    bb_file_filter f{};
    f.status = BB_STATUS_RECONSTRUCTED;
    bb_file_entry_ex page[8]{};
    uint32_t n = 0;
    uint64_t total = 0;
    ASSERT_EQ(bb_count_files_ex(session, &f, &total, &gen), 0) << bb_last_error();
    EXPECT_EQ(total, 1u);
    ASSERT_EQ(bb_query_files_ex(session, &f, 0, 8, page, &n, &gen), 0) << bb_last_error();
    ASSERT_EQ(n, 1u);
    EXPECT_STREQ(page[0].base.name, "carved_01.jpg");
    EXPECT_STREQ(page[0].source, "carver_jpg");

    // Literal '%' wildcard escaping in query
    f = bb_file_filter{};
    f.status = BB_STATUS_ALL;
    f.query = "100%";
    ASSERT_EQ(bb_query_files_ex(session, &f, 0, 8, page, &n, &gen), 0) << bb_last_error();
    ASSERT_EQ(n, 1u);
    EXPECT_STREQ(page[0].base.name, "photo_100%.jpg");

    // Category = Other + size filter + sort by size_desc
    f = bb_file_filter{};
    f.status = BB_STATUS_ALL;
    f.category = "Other";
    ASSERT_EQ(bb_query_files_ex(session, &f, 0, 8, page, &n, &gen), 0) << bb_last_error();
    ASSERT_EQ(n, 1u);
    EXPECT_STREQ(page[0].base.name, "notes.bin");

    f = bb_file_filter{};
    f.status = BB_STATUS_ALL;
    f.size_min = 1500;
    f.order_by = "size_desc";
    ASSERT_EQ(bb_query_files_ex(session, &f, 0, 8, page, &n, &gen), 0) << bb_last_error();
    ASSERT_EQ(n, 3u);
    EXPECT_EQ(page[0].base.size_bytes, 9000u);
    EXPECT_EQ(page[1].base.size_bytes, 5000u);
    EXPECT_EQ(page[2].base.size_bytes, 2000u);

    // Date range + bulk id query
    f = bb_file_filter{};
    f.status = BB_STATUS_ALL;
    f.date_from = 1700000150;
    f.date_to = 1700000250;
    uint64_t ids[8]{};
    uint32_t idCount = 0;
    ASSERT_EQ(bb_query_file_ids_ex(session, &f, ids, 8, &idCount, &gen), 0) << bb_last_error();
    ASSERT_EQ(idCount, 1u);
    EXPECT_EQ(ids[0], page[0].base.file_id);

    // Extension filter: comma list, dot/case tolerant, excludes others.
    // include_duplicates on so dup.jpg (carver_duplicate) is visible too.
    f = bb_file_filter{};
    f.status = BB_STATUS_ALL;
    f.include_duplicates = 1;
    f.extensions = ".JPG, png";
    ASSERT_EQ(bb_query_files_ex(session, &f, 0, 8, page, &n, &gen), 0) << bb_last_error();
    ASSERT_EQ(n, 3u) << "jpg files: photo_100%.jpg, carved_01.jpg, dup.jpg";
    for (uint32_t i = 0; i < n; ++i) {
        EXPECT_STREQ(page[i].extension, "jpg");
    }

    f.include_duplicates = 0;
    ASSERT_EQ(bb_query_files_ex(session, &f, 0, 8, page, &n, &gen), 0) << bb_last_error();
    EXPECT_EQ(n, 2u) << "duplicate hidden by default";

    f = bb_file_filter{};
    f.status = BB_STATUS_ALL;
    f.extensions = "pdf";
    ASSERT_EQ(bb_count_files_ex(session, &f, &total, &gen), 0) << bb_last_error();
    EXPECT_EQ(total, 1u);

    // Selected-bytes sum over hand-picked ids: 5000 + 2000, foreign id skipped.
    uint64_t picked[3] = {0, 0, UINT64_MAX};
    uint64_t totalBytes = 0;
    {
        bb_file_filter all{};
        all.status = BB_STATUS_ALL;
        uint64_t allIds[8]{};
        uint32_t allCount = 0;
        ASSERT_EQ(bb_query_file_ids_ex(session, &all, allIds, 8, &allCount, &gen), 0) << bb_last_error();
        ASSERT_GE(allCount, 2u);
        // id order is size_desc here only by accident of the previous filter;
        // collect sizes through the sum API instead of assuming an order.
        picked[0] = allIds[0];
        picked[1] = allIds[1];
        ASSERT_EQ(bb_query_selected_bytes(session, picked, 3, &totalBytes, &gen), 0) << bb_last_error();
        // Whatever the first two rows are, the foreign id must contribute 0.
        uint64_t pairSum = 0;
        ASSERT_EQ(bb_query_selected_bytes(session, picked, 2, &totalBytes, &gen), 0);
        pairSum = totalBytes;
        ASSERT_EQ(bb_query_selected_bytes(session, picked, 3, &totalBytes, &gen), 0);
        EXPECT_EQ(totalBytes, pairSum) << "foreign id must be skipped";
        EXPECT_GT(pairSum, 0u);
    }

    bb_scan_destroy(session);
}

TEST(ApiScan, DestSpacePreflight) {
    const std::string tmpRoot = std::filesystem::temp_directory_path().string();
    uint64_t avail = 0;
    ASSERT_EQ(bb_check_dest_space(tmpRoot.c_str(), &avail), 0) << bb_last_error();
    EXPECT_GT(avail, 0u);

    // A not-yet-created child resolves through its existing parent.
    const std::string child = (std::filesystem::path(tmpRoot) / "bb_destspace_probe" / "deeper").string();
    uint64_t availChild = 0;
    ASSERT_EQ(bb_check_dest_space(child.c_str(), &availChild), 0) << bb_last_error();
    EXPECT_GT(availChild, 0u);

    EXPECT_EQ(bb_check_dest_space(nullptr, &avail), -1);
    EXPECT_EQ(bb_check_dest_space("", &avail), -1);
}

TEST(ApiSessionOpen, ReopensCompletedAndInterruptedSessionsAndScansPartition) {
    ApiScanTemp tmp("byteback_api_open_session");
    const auto fat = byteback::testfix::buildFat16Volume();
    const auto mbr = byteback::testfix::buildMbrDiskWithFatPartition(fat, 64);
    const std::string img = writeImage(mbr, "byteback_api_open_mbr");

    // 1. Missing DB must fail and must not create a file.
    int resumable = -1;
    EXPECT_EQ(bb_scan_open(img.c_str(), tmp.dbPath.c_str(), nullptr, nullptr, nullptr, nullptr, &resumable),
              nullptr);
    EXPECT_FALSE(std::filesystem::exists(tmp.dbPath));

    // 2. Partition-scoped scan via bb_scan_create_ex on partition at sector 64.
    bb_scan_options_ex ex{};
    ex.base.source_id = img.c_str();
    ex.base.deep = 1;
    ex.base.db_path = tmp.dbPath.c_str();
    ex.partition_start_sector = 64;
    ex.partition_size_sectors = fat.size() / 512;
    EXPECT_EQ(bb_detect_encryption_at(img.c_str(), 64), BB_ENCRYPTION_NONE);

    bb_scan_session* s1 = bb_scan_create_ex(&ex);
    ASSERT_NE(s1, nullptr) << bb_last_error();
    std::atomic<bool> done{false};
    auto onEv = [](bb_scan_event_kind k, const char*, void* u) {
        if (k == BB_SCAN_EVENT_COMPLETED || k == BB_SCAN_EVENT_STOPPED || k == BB_SCAN_EVENT_FAILED) {
            static_cast<std::atomic<bool>*>(u)->store(true);
        }
    };
    ASSERT_EQ(bb_scan_start(s1, nullptr, nullptr, onEv, &done), 0) << bb_last_error();
    for (int i = 0; i < 400 && !done.load(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    ASSERT_TRUE(done.load());
    bb_scan_destroy(s1);

    // 3. Reopen completed DB: browsable immediately, not resumable.
    bb_scan_session* s2 = bb_scan_open(img.c_str(), tmp.dbPath.c_str(), nullptr, nullptr, onEv, &done, &resumable);
    ASSERT_NE(s2, nullptr) << bb_last_error();
    EXPECT_EQ(resumable, 0);
    bb_file_entry_ex rows[8]{};
    uint32_t n = 0, gen = 0;
    ASSERT_EQ(bb_query_files_ex(s2, nullptr, 0, 8, rows, &n, &gen), 0) << bb_last_error();
    EXPECT_GE(n, 1u);
    bb_scan_destroy(s2);

    // 4. Mark scan row status=0 (simulated crash mid-deep-scan) -> reopen is resumable and completes.
    {
        byteback::MetadataStore store;
        ASSERT_TRUE(store.open(tmp.dbPath));
        const int64_t sid = store.getLatestScanId();
        ASSERT_GT(sid, 0);
        ASSERT_TRUE(store.setScanRunning(sid));
        store.close();
    }
    done.store(false);
    bb_scan_session* s3 = bb_scan_open(img.c_str(), tmp.dbPath.c_str(), nullptr, nullptr, onEv, &done, &resumable);
    ASSERT_NE(s3, nullptr) << bb_last_error();
    EXPECT_EQ(resumable, 1);
    ASSERT_EQ(bb_scan_resume(s3), 0) << bb_last_error();
    for (int i = 0; i < 400 && !done.load(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    EXPECT_TRUE(done.load());
    bb_scan_destroy(s3);
}

TEST(ApiExpert, PhaseDEFExtendedFacadeEndToEnd) {
    namespace fs = std::filesystem;
    const auto fat = byteback::testfix::buildFat16Volume();
    const std::string img = writeImage(fat, "byteback_api_def_ext");

    // F1: raw source hex read, raw byte search, and Shannon entropy
    uint8_t boot[512]{};
    uint32_t got = 0;
    ASSERT_EQ(bb_read_source_range(img.c_str(), 0, sizeof(boot), boot, &got), 0) << bb_last_error();
    ASSERT_EQ(got, 512u);
    EXPECT_EQ(boot[510], 0x55);
    EXPECT_EQ(boot[511], 0xAA);
    EXPECT_GT(bb_calc_entropy(boot, got), 0.0);

    const uint8_t needle[5] = {'F', 'A', 'T', '1', '6'};
    uint64_t hits[8]{};
    uint32_t hitCount = 0;
    ASSERT_EQ(bb_hex_search_source(img.c_str(), needle, sizeof(needle), hits, 8, &hitCount), 0) << bb_last_error();
    EXPECT_GE(hitCount, 1u);

    // F3: bb_image_start_ex with SHA-256 and bad sector counter
    const std::string imgOut = (fs::temp_directory_path() / "byteback_api_def_copy.img").string();
    std::error_code ec;
    fs::remove(imgOut, ec);
    fs::remove(imgOut + ".part", ec);
    fs::remove(imgOut + ".part.json", ec);
    bb_image_job* job = bb_image_start_ex(img.c_str(), imgOut.c_str(), BB_IMAGE_RAW, 0, nullptr, nullptr);
    ASSERT_NE(job, nullptr) << bb_last_error();
    for (int i = 0; i < 600 && bb_image_state(job) == BB_IMAGE_RUNNING; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    EXPECT_EQ(bb_image_state(job), BB_IMAGE_COMPLETE);
    char md5[64]{}, sha256[128]{};
    EXPECT_EQ(bb_image_md5(job, md5, sizeof(md5)), 32);
    EXPECT_EQ(bb_image_sha256(job, sha256, sizeof(sha256)), 64);
    EXPECT_EQ(bb_image_bad_sectors(job), 0u);
    bb_image_destroy(job);
    fs::remove(imgOut, ec);

    // F5 + D2: case info persistence, recovery MD5+SHA-256 hashes, bb_scan_open_ex progress
    ApiScanTemp tmp("byteback_api_def_db");
    bb_scan_options opts{};
    opts.source_id = img.c_str();
    opts.deep = 0;
    opts.db_path = tmp.dbPath.c_str();
    bb_scan_session* s = bb_scan_create(&opts);
    ASSERT_NE(s, nullptr) << bb_last_error();
    std::atomic<bool> done{false};
    auto onEv = [](bb_scan_event_kind k, const char*, void* u) {
        if (k == BB_SCAN_EVENT_COMPLETED || k == BB_SCAN_EVENT_STOPPED || k == BB_SCAN_EVENT_FAILED) {
            static_cast<std::atomic<bool>*>(u)->store(true);
        }
    };
    ASSERT_EQ(bb_scan_start(s, nullptr, nullptr, onEv, &done), 0) << bb_last_error();
    for (int i = 0; i < 400 && !done.load(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    ASSERT_TRUE(done.load());

    bb_case_info ci{};
    std::snprintf(ci.case_number, sizeof(ci.case_number), "CASE-2026-42");
    std::snprintf(ci.investigator, sizeof(ci.investigator), "Alice");
    std::snprintf(ci.agency, sizeof(ci.agency), "Byteback Lab");
    std::snprintf(ci.notes, sizeof(ci.notes), "Verified chain");
    ASSERT_EQ(bb_case_info_set(s, &ci), 0) << bb_last_error();
    bb_case_info loaded{};
    ASSERT_EQ(bb_case_info_get(s, &loaded), 0) << bb_last_error();
    EXPECT_STREQ(loaded.case_number, "CASE-2026-42");
    EXPECT_STREQ(loaded.investigator, "Alice");
    EXPECT_STREQ(loaded.notes, "Verified chain");

    const uint64_t fid = namedFileId(s, "TEST.TXT");
    ASSERT_NE(fid, 0u);
    const fs::path recOut = fs::temp_directory_path() / "byteback_api_def_rec";
    fs::remove_all(recOut, ec);
    fs::create_directories(recOut);
    RecoverSeen seen;
    ASSERT_EQ(bb_recover_files(s, &fid, 1, recOut.string().c_str(), recoverProgressDone, collectRecovered, &seen), 0)
        << bb_last_error();
    for (int i = 0; i < 400 && !seen.finished; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
    ASSERT_EQ(seen.recovered, 1);
    char rmd5[64]{}, rsha[128]{};
    EXPECT_EQ(bb_recover_file_hashes(s, fid, rmd5, sizeof(rmd5), rsha, sizeof(rsha)), 1);
    EXPECT_EQ(std::strlen(rmd5), 32u);
    EXPECT_EQ(std::strlen(rsha), 64u);
    bb_scan_destroy(s);
    fs::remove_all(recOut, ec);

    // D2: bb_scan_open_ex reports completed progress=1.0
    int resumable = -1;
    double prog = -1.0;
    bb_scan_session* s2 = bb_scan_open_ex(img.c_str(), tmp.dbPath.c_str(), BB_UNLOCK_NONE, nullptr,
                                          nullptr, nullptr, onEv, &done, &resumable, &prog);
    ASSERT_NE(s2, nullptr) << bb_last_error();
    EXPECT_EQ(resumable, 0);
    EXPECT_DOUBLE_EQ(prog, 1.0);
    bb_scan_destroy(s2);
}

TEST(ApiSecurityHardening, PhaseARegressions) {
    // 1. bb_raid_detect_ex must reject > 16 members (no member_order[16] overflow).
    std::vector<const char*> members(20, "dummy.img");
    bb_raid_layout_report rep{};
    EXPECT_EQ(bb_raid_detect_ex(members.data(), 20, &rep), -1);

    // 2. bb_scan_create accepts BB_UNLOCK_BITLOCKER_BEK (7) and BB_UNLOCK_BITLOCKER_CLEARKEY (8).
    ApiScanTemp tmp("phase_a_sec");
    const std::string img = writeImage(byteback::testfix::buildFat16Volume(), "phase_a_sec_fat");
    bb_scan_options bekOpts{};
    bekOpts.source_id = img.c_str();
    bekOpts.db_path = tmp.dbPath.c_str();
    bekOpts.unlock_kind = BB_UNLOCK_BITLOCKER_BEK;
    bekOpts.unlock_secret = "dummy.bek";
    bb_scan_session* sBek = bb_scan_create(&bekOpts);
    ASSERT_NE(sBek, nullptr) << bb_last_error();
    bb_scan_destroy(sBek);

    bb_scan_options ckOpts{};
    ckOpts.source_id = img.c_str();
    ckOpts.db_path = tmp.dbPath.c_str();
    ckOpts.unlock_kind = BB_UNLOCK_BITLOCKER_CLEARKEY;
    ckOpts.unlock_secret = nullptr;
    bb_scan_session* sCk = bb_scan_create(&ckOpts);
    ASSERT_NE(sCk, nullptr) << bb_last_error();
    bb_scan_destroy(sCk);

    // 3. bb_repair_media_file must refuse in-place overwrite of corrupt_path.
    char summary[128]{};
    EXPECT_EQ(bb_repair_media_file(img.c_str(), nullptr, img.c_str(), summary, sizeof(summary)), -1);

    // 4. bb_repair_partition_table_preview returns -2 when output buffer is too small, and valid JSON otherwise.
    char tiny[8]{};
    EXPECT_EQ(bb_repair_partition_table_preview(img.c_str(), tiny, sizeof(tiny)), -2);
    char plan[4096]{};
    EXPECT_EQ(bb_repair_partition_table_preview(img.c_str(), plan, sizeof(plan)), 0) << bb_last_error();
    EXPECT_NE(std::string(plan).find("\"destructive\":false"), std::string::npos);

    // 5. Optical drive \\.\CdRom0 resolves cleanly to index 1000.
    std::string drivePath;
    byteback::ScanTarget target;
    int driveIdx = -1;
    EXPECT_TRUE(byteback::api::resolveSource("\\\\.\\CdRom0", drivePath, target, driveIdx));
    EXPECT_EQ(driveIdx, 1000);
}

TEST(ApiScanPhaseF, IndexedFoldersFtsSearchSelectedBytesDedupAndSimd) {
    ApiScanTemp tmp("phase_f_perf");
    const std::string img = writeImage(byteback::testfix::buildFat16Volume(), "phase_f_fat");
    bb_scan_options opts{};
    opts.source_id = img.c_str();
    opts.db_path = tmp.dbPath.c_str();
    bb_scan_session* s = bb_scan_create(&opts);
    ASSERT_NE(s, nullptr) << bb_last_error();

    std::atomic<bool> done{false};
    auto onEv = [](bb_scan_event_kind, const char*, void* u) { static_cast<std::atomic<bool>*>(u)->store(true); };
    ASSERT_EQ(bb_scan_start(s, nullptr, nullptr, onEv, &done), 0);
    for (int i = 0; i < 400 && !done.load(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));

    // Seed synthetic rows across nested folders and sibling prefixes (/Users/a vs /Users/ab).
    {
        byteback::MetadataStore st;
        ASSERT_TRUE(st.open(tmp.dbPath));
        const int64_t scanId = st.getLatestScanId();
        ASSERT_GT(scanId, 0);
        std::vector<byteback::FileRecord> batch;
        auto mk = [](const char* name, const char* ext, const char* path, uint64_t sz) {
            byteback::FileRecord r;
            r.name = name; r.extension = ext; r.path = path;
            r.sizeBytes = sz; r.status = 0; r.confidence = 90;
            r.category = "Document"; r.source = "ntfs";
            return r;
        };
        batch.push_back(mk("report_alpha.PDF", "PDF", "/Users/a/report_alpha.PDF", 1000));
        batch.push_back(mk("nested.pdf", "pdf", "/Users/a/sub/nested.pdf", 2000));
        batch.push_back(mk("sibling.pdf", "pdf", "/Users/ab/sibling.pdf", 4000));
        ASSERT_TRUE(st.insertFilesBatch(scanId, batch));
    }

    uint32_t gen = 0;
    // 1. bb_query_folders uses precomputed parent_dir and returns /Users/a, /Users/a/sub, /Users/ab.
    bb_folder_entry folders[16]{};
    uint32_t fCount = 0;
    ASSERT_EQ(bb_query_folders(s, folders, 16, &fCount, &gen), 0) << bb_last_error();
    bool sawA = false, sawASub = false, sawAb = false;
    for (uint32_t i = 0; i < fCount; ++i) {
        if (std::string(folders[i].path) == "/Users/a") sawA = true;
        if (std::string(folders[i].path) == "/Users/a/sub") sawASub = true;
        if (std::string(folders[i].path) == "/Users/ab") sawAb = true;
    }
    EXPECT_TRUE(sawA && sawASub && sawAb);

    // 2. folder_prefix "/users/a" (case-insensitive) matches /Users/a and /Users/a/sub, NEVER /Users/ab!
    bb_file_filter flt{};
    flt.status = BB_STATUS_ALL;
    flt.folder_prefix = "/users/a";
    bb_file_entry_ex page[16]{};
    uint32_t n = 0;
    ASSERT_EQ(bb_query_files_ex(s, &flt, 0, 16, page, &n, &gen), 0) << bb_last_error();
    ASSERT_EQ(n, 2u);

    // 3. FTS5 query + case-insensitive extension filter (inserted as "PDF", queried as "pdf").
    flt = bb_file_filter{};
    flt.status = BB_STATUS_ALL;
    flt.query = "alpha";
    flt.extensions = "pdf";
    ASSERT_EQ(bb_query_files_ex(s, &flt, 0, 16, page, &n, &gen), 0) << bb_last_error();
    ASSERT_EQ(n, 1u);
    EXPECT_STREQ(page[0].base.name, "report_alpha.PDF");
    EXPECT_STREQ(page[0].extension, "pdf");

    // 4. bb_query_selected_bytes deduplicates repeated IDs (must return 1000, not 3000).
    const uint64_t dupIds[3] = {page[0].base.file_id, page[0].base.file_id, page[0].base.file_id};
    uint64_t sumBytes = 0;
    ASSERT_EQ(bb_query_selected_bytes(s, dupIds, 3, &sumBytes, &gen), 0) << bb_last_error();
    EXPECT_EQ(sumBytes, 1000u);

    bb_scan_destroy(s);

    // 5. SIMD helpers (AVX2 + _mm256_zeroupper + scalar tail).
    std::vector<uint8_t> z(519, 0);
    EXPECT_TRUE(byteback::simd::isAllZeroBlock(z.data(), z.size()));
    z[518] = 1;
    EXPECT_FALSE(byteback::simd::isAllZeroBlock(z.data(), z.size()));
    std::vector<uint8_t> a(263, 0xAA), b(263, 0x55);
    byteback::simd::xorBuffers(a.data(), b.data(), a.size());
    for (uint8_t byte : a) EXPECT_EQ(byte, 0xFFu);
}

TEST(ApiScan, PerSessionPhaseStateIsolationAndAndroidMtpRouting) {
    // 1. Two concurrent ScanCoordinator sessions keep strictly isolated
    //    ScanPhaseState instances: neither overwrites the other's phase,
    //    progress counters, or carveInitFailed flag.
    ApiScanTemp tmpA("wave5_phase_iso_a");
    ApiScanTemp tmpB("wave5_phase_iso_b");
    auto fatVol = byteback::testfix::buildFat16Volume();
    auto disk = byteback::testfix::buildMbrDiskWithFatPartition(fatVol, 2048);
    const auto png = byteback::testfix::buildMinimalValidPng();
    const size_t pngOff = (2048 + 3000) * size_t{512};
    ASSERT_LT(pngOff + png.size(), disk.size());
    std::memcpy(disk.data() + pngOff, png.data(), png.size());
    tmpA.imagePath = writeImage(disk, "wave5_phase_iso_a");
    tmpB.imagePath = writeImage(disk, "wave5_phase_iso_b");

    byteback::ScanCoordinator coordA;
    byteback::ScanCoordinator coordB;
    std::atomic<bool> aEntered{false};
    std::atomic<bool> aRelease{false};
    std::atomic<int> aDone{-1};
    std::atomic<int> bDone{-1};

    byteback::ScanTarget tA;
    tA.imagePath = tmpA.imagePath;
    coordA.startScan(
        "image", "quick", [](const byteback::FileRecord&) {},
        [&](uint64_t, uint64_t) {
            if (!aEntered.exchange(true, std::memory_order_acq_rel)) {
                const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
                while (!aRelease.load(std::memory_order_acquire) &&
                       std::chrono::steady_clock::now() < deadline) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                }
            }
        },
        nullptr, nullptr, [&](int st) { aDone.store(st, std::memory_order_release); },
        nullptr, tA);
    ASSERT_TRUE(waitFor(aEntered, 10000));

    // While coordA is paused inside "metadata", run coordB in "carve_only" mode
    // to completion. coordB transitions its own phaseState to "carve" and advances
    // its counters; coordA's phaseState MUST remain untouched ("metadata", no error).
    byteback::ScanTarget tB;
    tB.imagePath = tmpB.imagePath;
    coordB.startScan(
        "image", "carve_only", [](const byteback::FileRecord&) {},
        [](uint64_t, uint64_t) {},
        nullptr, nullptr, [&](int st) { bDone.store(st, std::memory_order_release); },
        nullptr, tB);
    {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (bDone.load(std::memory_order_acquire) < 0 &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
    }
    ASSERT_EQ(bDone.load(), 1);
    EXPECT_STREQ(coordA.phaseState().scanPhase.load(std::memory_order_relaxed), "metadata");
    EXPECT_STREQ(coordB.phaseState().scanPhase.load(std::memory_order_relaxed), "carve");
    EXPECT_GT(coordB.phaseState().phaseTotal.load(std::memory_order_relaxed), 0u);

    // Mutating coordB's carveInitFailed must not leak into coordA.
    coordB.phaseState().carveInitFailed.store(true, std::memory_order_relaxed);
    EXPECT_FALSE(coordA.phaseState().carveInitFailed.load(std::memory_order_relaxed));

    aRelease.store(true, std::memory_order_release);
    {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (aDone.load(std::memory_order_acquire) < 0 &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(2));
        }
    }
    coordA.stopScan();
    coordB.stopScan();
    EXPECT_EQ(aDone.load(), 1);

    // 2. android-mtp:<id> routes through isRaidSourceId -> assembleAndroidSourceVolume("mtp:...").
    EXPECT_TRUE(byteback::api::isRaidSourceId("android-mtp:test-wpd-device-001"));
    bb_scan_options mtpOpts{};
    mtpOpts.source_id = "android-mtp:test-wpd-device-001";
    mtpOpts.db_path = tmpA.dbPath.c_str();
    bb_scan_session* mtpSession = bb_scan_create(&mtpOpts);
    EXPECT_EQ(mtpSession, nullptr);
    const std::string err = bb_last_error() ? bb_last_error() : "";
    EXPECT_FALSE(err.empty());
    EXPECT_EQ(err.find("not a RAID"), std::string::npos) << err;
}

TEST(ApiScan, ResumeStreamingHydrationOver5000Rows) {
    ApiScanTemp tmp("wave5_resume_stream_hydrate");
    auto fatVol = byteback::testfix::buildFat16Volume();
    auto disk = byteback::testfix::buildMbrDiskWithFatPartition(fatVol, 2048);
    const auto png = byteback::testfix::buildMinimalValidPng();
    const size_t pngOff = (2048 + 3000) * size_t{512};
    ASSERT_LT(pngOff + png.size(), disk.size());
    std::memcpy(disk.data() + pngOff, png.data(), png.size());
    tmp.imagePath = writeImage(disk, "wave5_resume_stream_hydrate");

    // Seed a paused deep-scan DB with metadata_complete = 1 and 5,000 stored rows
    // (> 4096 keyset page size) so bb_scan_resume exercises multi-page keyset
    // streaming hydration into DedupIndex without OFFSET or runs_json reads.
    constexpr size_t kSeededRows = 5000u;
    {
        byteback::MetadataStore st;
        ASSERT_TRUE(st.open(tmp.dbPath));
        const int64_t scanId = st.createScan(byteback::kScanImageDriveIndex, "deep", disk.size() / 512);
        ASSERT_GT(scanId, 0);
        ASSERT_TRUE(st.updateScanProgress(scanId, 100));
        ASSERT_TRUE(st.updateScanCheckpoint(scanId, true, 0));
        ASSERT_TRUE(st.completeScan(scanId, 4)); // paused

        std::vector<byteback::FileRecord> batch;
        batch.reserve(1000u);
        for (size_t i = 0; i < kSeededRows; ++i) {
            byteback::FileRecord r;
            r.name = "seed_" + std::to_string(i) + ".bin";
            r.path = "/seeded/" + r.name;
            r.extension = "bin";
            r.startSector = 100000ull + static_cast<uint64_t>(i) * 4ull;
            r.endSector = r.startSector + 1ull;
            r.sizeBytes = 1024;
            r.status = 0;
            r.confidence = 85;
            r.category = "Other";
            r.source = (i == 4500u) ? "carver" : "ntfs_mft";
            if (i == 4500u) {
                r.startByteOffset = 64u;
                r.contentHash = "0123456789abcdef0123456789abcdef";
            }
            batch.push_back(std::move(r));
            if (batch.size() == 1000u) {
                ASSERT_TRUE(st.insertFilesBatch(scanId, batch));
                batch.clear();
            }
        }
        if (!batch.empty()) ASSERT_TRUE(st.insertFilesBatch(scanId, batch));
        st.close();
    }

    ScanProbe probe;
    int resumable = -1;
    bb_scan_session* session = bb_scan_open(tmp.imagePath.c_str(), tmp.dbPath.c_str(),
                                            probeProgress, probeResults, probeEvents, &probe,
                                            &resumable);
    ASSERT_NE(session, nullptr) << bb_last_error();
    ASSERT_EQ(resumable, 1);

    ASSERT_EQ(bb_scan_resume(session), 0) << bb_last_error();
    EXPECT_TRUE(waitFor(probe.completed, 30000)) << "resumed deep scan after streaming hydration never completed";

    // Wait for terminal event before inspecting dedup/DB state.
    {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(15);
        while (probe.terminalEvent.load(std::memory_order_acquire) == 0 &&
               std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    }
    EXPECT_EQ(probe.terminalEvent.load(), static_cast<int>(BB_SCAN_EVENT_COMPLETED));
    EXPECT_TRUE(probe.sawPng.load()) << "carve phase after streaming hydration did not find embedded PNG";

    // Prove page-2 rows (>4096) were hydrated into DedupIndex via keyset streaming.
    byteback::FileRecord page2Carve;
    page2Carve.source = "carver";
    page2Carve.startSector = 100000ull + 4500ull * 4ull;
    page2Carve.endSector = page2Carve.startSector + 1ull;
    page2Carve.startByteOffset = 64u;
    page2Carve.sizeBytes = 1024;
    EXPECT_TRUE(session->dedup.isStoredCarve(page2Carve));

    byteback::FileRecord page2MetaOverlap;
    page2MetaOverlap.source = "carver";
    page2MetaOverlap.startSector = 100000ull + 4999ull * 4ull;
    page2MetaOverlap.endSector = page2MetaOverlap.startSector + 1ull;
    page2MetaOverlap.sizeBytes = 1024;
    EXPECT_TRUE(session->dedup.markDuplicate(page2MetaOverlap));
    EXPECT_EQ(page2MetaOverlap.path, "/dup_of/seeded/seed_4999.bin");

    uint64_t total = 0;
    uint32_t gen = 0;
    ASSERT_EQ(bb_count_files_ex(session, nullptr, &total, &gen), 0) << bb_last_error();
    EXPECT_GT(total, static_cast<uint64_t>(kSeededRows));

    bb_scan_destroy(session);
}
