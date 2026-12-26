#include <QAbstractItemModel>
#include <QCoreApplication>
#include <QEventLoop>
#include <QFile>
#include <QStringList>
#include <QTimer>

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <functional>
#include <string>

#include "hex_inspector.h"
#include "preview_gate.h"
#include "report_exporter.h"
#include "scan_controller.h"

#include <QTemporaryDir>

namespace {

constexpr int kExpectedFiles = 2500;

class EventProbeController : public ScanController
{
public:
    using ScanController::handleScanEvent;
    using ScanController::deliverFacadeMessage;
    using ScanController::FacadeMessage;

    void deliverBatch(uint32_t count)
    {
        FacadeMessage message;
        message.type = FacadeMessage::Type::Results;
        message.streamedCount = count;
        deliverFacadeMessage(std::move(message));
    }

    void deliverProgress(uint64_t scanned, uint64_t total)
    {
        FacadeMessage message;
        message.type = FacadeMessage::Type::Progress;
        message.progress.bytes_scanned = scanned;
        message.progress.bytes_total = total;
        deliverFacadeMessage(std::move(message));
    }

    void deliverEvent(bb_scan_event_kind kind)
    {
        FacadeMessage message;
        message.type = FacadeMessage::Type::Event;
        message.eventKind = kind;
        deliverFacadeMessage(std::move(message));
    }
};

// Every pin below is one reachable or one unreachable transition of the
// controller state machine documented in scan_controller.cpp. The reducer is
// driven directly so the pins are deterministic; the live-scan tests cover
// the facade-produced orderings end to end.
int runEventOrdering()
{
    int failures = 0;
    const auto check = [&failures](bool ok, const char* name, int detail) {
        if (!ok) {
            std::fprintf(stderr, "EVENT_ORDERING_FAIL %s detail=%d\n", name, detail);
            ++failures;
        }
    };

    // Lifecycle-state absorption, driven at the reducer level.
    {
        EventProbeController ordered;
        ordered.handleScanEvent(BB_SCAN_EVENT_PAUSED, QString());
        ordered.handleScanEvent(BB_SCAN_EVENT_STOPPED, QString());
        check(ordered.state() == ScanController::Idle,
              "paused-then-stopped state", static_cast<int>(ordered.state()));
    }
    {
        EventProbeController inverted;
        inverted.handleScanEvent(BB_SCAN_EVENT_STOPPED, QString());
        inverted.handleScanEvent(BB_SCAN_EVENT_PAUSED, QString());
        check(inverted.state() == ScanController::Idle,
              "stopped-then-paused state", static_cast<int>(inverted.state()));
    }
    {
        EventProbeController completed;
        completed.handleScanEvent(BB_SCAN_EVENT_COMPLETED, QString());
        completed.handleScanEvent(BB_SCAN_EVENT_PAUSED, QString());
        check(completed.state() == ScanController::Completed,
              "completed-then-paused state", static_cast<int>(completed.state()));
    }
    {
        EventProbeController failed;
        failed.handleScanEvent(BB_SCAN_EVENT_FAILED, QString());
        failed.handleScanEvent(BB_SCAN_EVENT_PAUSED, QString());
        check(failed.state() == ScanController::Failed,
              "failed-then-paused state", static_cast<int>(failed.state()));
    }
    // The first terminal event wins; a second terminal event never moves the
    // state machine again.
    {
        EventProbeController doubled;
        doubled.handleScanEvent(BB_SCAN_EVENT_COMPLETED, QString());
        doubled.handleScanEvent(BB_SCAN_EVENT_STOPPED, QString());
        check(doubled.state() == ScanController::Completed,
              "completed-then-stopped state", static_cast<int>(doubled.state()));
    }
    {
        EventProbeController doubled;
        doubled.handleScanEvent(BB_SCAN_EVENT_STOPPED, QString());
        doubled.handleScanEvent(BB_SCAN_EVENT_COMPLETED, QString());
        check(doubled.state() == ScanController::Idle,
              "stopped-then-completed state", static_cast<int>(doubled.state()));
    }

    // RESET in the legitimate pause/resume flow still applies: PAUSED is not
    // terminal, so the generation boundary of a resumed scan must clear the
    // model even though a PAUSED event was consumed earlier.
    {
        EventProbeController resumed;
        resumed.deliverBatch(3);
        resumed.deliverEvent(BB_SCAN_EVENT_PAUSED);
        resumed.deliverEvent(BB_SCAN_EVENT_RESET);
        check(resumed.resultsModel()->totalCount() == 0,
              "reset-after-paused total", resumed.resultsModel()->totalCount());
        check(resumed.filesFound() == 0, "reset-after-paused count", resumed.filesFound());
    }

    // RESET before the terminal event is the generation boundary: the count
    // drops to zero. The generation itself moves when a page is read, which
    // GenerationMismatchDiscardsAndRefetches pins.
    {
        EventProbeController preReset;
        preReset.deliverBatch(4);
        preReset.deliverEvent(BB_SCAN_EVENT_RESET);
        check(preReset.resultsModel()->totalCount() == 0,
              "preterminal-reset total", preReset.resultsModel()->totalCount());
        check(preReset.filesFound() == 0,
              "preterminal-reset count", preReset.filesFound());
    }

    // Post-terminal uniformity: once a terminal event is consumed the scan
    // is over, so every later message — results, RESET, progress, events —
    // is absorbed. Half-absorption is the generation corruption this pins
    // against: dropping RESET while appending post-reset rows would mix two
    // generations of file ids in one model.
    {
        EventProbeController postTerminal;
        postTerminal.deliverBatch(3);
        const int countAtTerminal = postTerminal.resultsModel()->totalCount();
        const int generationAtTerminal = postTerminal.resultsModel()->generation();
        postTerminal.deliverEvent(BB_SCAN_EVENT_STOPPED);
        postTerminal.deliverEvent(BB_SCAN_EVENT_RESET);
        check(postTerminal.resultsModel()->totalCount() == countAtTerminal,
              "postterminal-reset total", postTerminal.resultsModel()->totalCount());
        check(postTerminal.resultsModel()->generation() == generationAtTerminal,
              "postterminal-reset generation", postTerminal.resultsModel()->generation());
        postTerminal.deliverBatch(5);
        check(postTerminal.resultsModel()->totalCount() == countAtTerminal,
              "postterminal-results total", postTerminal.resultsModel()->totalCount());
        check(postTerminal.filesFound() == countAtTerminal,
              "postterminal-results count", postTerminal.filesFound());
        const double progressAtTerminal = postTerminal.progress();
        postTerminal.deliverProgress(5, 10);
        check(postTerminal.progress() == progressAtTerminal,
              "postterminal-progress", static_cast<int>(postTerminal.progress() * 100));
    }

    // Pre-terminal batches survive; the terminal event is the cut-off, not the
    // first drop: a batch delivered before COMPLETED stays counted.
    {
        EventProbeController cutoff;
        cutoff.deliverProgress(4, 10);
        cutoff.deliverBatch(2);
        cutoff.deliverEvent(BB_SCAN_EVENT_COMPLETED);
        check(cutoff.resultsModel()->totalCount() == 2,
              "preterminal-batch total", cutoff.resultsModel()->totalCount());
        check(cutoff.state() == ScanController::Completed,
              "preterminal-batch state", static_cast<int>(cutoff.state()));
        check(cutoff.progress() == 1.0,
              "completion-progress", static_cast<int>(cutoff.progress() * 100));
    }

    // No display cap: a batch past the old 10000-row limit still counts in
    // full, and no rows are held until a page is read.
    {
        constexpr uint32_t kLargeBatch = 10007;
        EventProbeController large;
        large.deliverBatch(kLargeBatch);
        check(large.filesFound() == static_cast<int>(kLargeBatch),
              "large-batch count", large.filesFound());
        check(large.resultsModel()->totalCount() == static_cast<int>(kLargeBatch),
              "large-batch model total", large.resultsModel()->totalCount());
        check(large.resultsModel()->rowCount() == 0,
              "large-batch rows held", large.resultsModel()->rowCount());
        large.deliverEvent(BB_SCAN_EVENT_RESET);
        check(large.resultsModel()->totalCount() == 0,
              "large-batch reset total", large.resultsModel()->totalCount());
        check(large.filesFound() == 0, "large-batch reset count", large.filesFound());
    }

    if (failures != 0) {
        return 1;
    }
    std::printf("EVENT_ORDERING_OK\n");
    return 0;
}

bool pumpUntil(const std::function<bool()>& predicate, int timeoutMs)
{
    if (predicate()) {
        return true;
    }

    QEventLoop loop;
    QTimer poll;
    QTimer limit;
    limit.setSingleShot(true);
    QObject::connect(&poll, &QTimer::timeout, &loop, [&predicate, &loop] {
        if (predicate()) {
            loop.quit();
        }
    });
    QObject::connect(&limit, &QTimer::timeout, &loop, &QEventLoop::quit);
    poll.start(5);
    limit.start(timeoutMs);
    loop.exec();
    return predicate();
}

// Batches no longer insert rows, so the first batch shows up as the count moving.
void armPauseAtFirstBatch(ScanController& controller, bool& pauseRequested)
{
    QObject::connect(&controller, &ScanController::filesFoundChanged,
                     &controller, [&controller, &pauseRequested] {
        if (!pauseRequested) {
            pauseRequested = true;
            controller.pause();
        }
    });
}

// The model holds one page at a time, so walk every page and count the rows.
int countAllRows(ResultsModel& model)
{
    int rows = 0;
    model.reload();
    for (int i = 0; i < 100; ++i) {
        rows += model.rowCount();
        if (!model.hasNext()) {
            break;
        }
        model.nextPage();
    }
    return rows;
}

bool started(const ScanController& controller)
{
    return controller.state() == ScanController::Scanning;
}

int runDbPlacement()
{
    using byteback::shell::ScanDbVolumeCandidate;

    int failures = 0;
    const auto check = [&failures](bool ok, const char* name, int detail) {
        if (!ok) {
            std::fprintf(stderr, "DB_PLACEMENT_FAIL %s detail=%d\n", name, detail);
            ++failures;
        }
    };

    check(byteback::shell::diskNumberSetsOverlap({1, 3}, {3, 4}),
          "overlap positive", 0);
    check(!byteback::shell::diskNumberSetsOverlap({1, 3}, {4, 5}),
          "overlap negative", 1);

    const QVector<ScanDbVolumeCandidate> candidates{
        {QStringLiteral("E:/"), std::vector<int>{2}},
        {QStringLiteral("F:/"), std::nullopt},
        {QStringLiteral("G:/"), std::vector<int>{1, 3}},
        {QStringLiteral("H:/"), std::vector<int>{0}},
    };
    const QVector<QString> roots = byteback::shell::nonEvidenceRoots(1, candidates);
    check(roots.size() == 2, "candidate count", roots.size());
    if (roots.size() == 2) {
        check(roots.at(0) == QStringLiteral("E:/"), "first candidate", 0);
        check(roots.at(1) == QStringLiteral("H:/"), "second candidate", 1);
    }

    if (failures != 0) {
        return 1;
    }
    std::printf("DB_PLACEMENT_OK\n");
    return 0;
}

int runPauseCancel(const QString& imagePath)
{
    ScanController controller;
    bool pauseRequested = false;
    bool cancelRequested = false;

    armPauseAtFirstBatch(controller, pauseRequested);
    QObject::connect(&controller, &ScanController::stateChanged, &controller, [&] {
        if (controller.state() == ScanController::Paused && !cancelRequested) {
            cancelRequested = true;
            controller.cancel();
        }
    });

    controller.startScan(imagePath);
    if (!started(controller)) {
        std::fprintf(stderr, "PAUSE_CANCEL_FAIL scan did not start\n");
        return 1;
    }

    const bool stopped = pumpUntil([&] {
        return cancelRequested && controller.state() == ScanController::Idle;
    }, 15000);
    if (!pauseRequested || !cancelRequested || !stopped) {
        std::fprintf(stderr, "PAUSE_CANCEL_FAIL pause=%d cancel=%d stopped=%d state=%d\n",
                     pauseRequested ? 1 : 0, cancelRequested ? 1 : 0, stopped ? 1 : 0,
                     static_cast<int>(controller.state()));
        return 1;
    }

    std::printf("PAUSE_CANCEL_OK\n");
    return 0;
}

int runPauseResumeReset(const QString& imagePath)
{
    ScanController controller;
    bool pauseRequested = false;
    bool resumeRequested = false;

    armPauseAtFirstBatch(controller, pauseRequested);
    QObject::connect(&controller, &ScanController::stateChanged, &controller, [&] {
        if (controller.state() == ScanController::Paused && !resumeRequested) {
            resumeRequested = true;
            controller.resume();
        }
    });

    controller.startScan(imagePath);
    if (!started(controller)) {
        std::fprintf(stderr, "PAUSE_RESUME_RESET_FAIL scan did not start\n");
        return 1;
    }

    const bool completed = pumpUntil([&] {
        return resumeRequested && controller.state() == ScanController::Completed;
    }, 30000);
    const int rows = countAllRows(*controller.resultsModel());
    const int generation = controller.resultsModel()->generation();
    if (!pauseRequested || !resumeRequested || !completed ||
        generation < 1 || rows != kExpectedFiles) {
        std::fprintf(stderr,
                     "PAUSE_RESUME_RESET_FAIL pause=%d resume=%d completed=%d generation=%d rows=%d state=%d\n",
                     pauseRequested ? 1 : 0, resumeRequested ? 1 : 0, completed ? 1 : 0,
                     generation, rows, static_cast<int>(controller.state()));
        return 1;
    }

    std::printf("PAUSE_RESUME_RESET_OK rows=%d generation=%d\n", rows, generation);
    return 0;
}

int runMidScanTeardown(const QString& imagePath)
{
    auto* controller = new ScanController();
    bool teardownRequested = false;
    bool destroyed = false;

    QObject::connect(controller, &QObject::destroyed, qApp, [&] {
        destroyed = true;
    });
    QObject::connect(controller, &ScanController::filesFoundChanged,
                     controller, [controller, &teardownRequested] {
        if (!teardownRequested) {
            teardownRequested = true;
            controller->deleteLater();
        }
    });

    controller->startScan(imagePath);
    if (!started(*controller)) {
        std::fprintf(stderr, "TEARDOWN_FAIL scan did not start\n");
        delete controller;
        return 1;
    }

    const bool joined = pumpUntil([&] {
        return destroyed;
    }, 20000);
    if (!joined) {
        std::fprintf(stderr, "TEARDOWN_FAIL destruction did not finish\n");
        if (!destroyed) {
            delete controller;
        }
        return 1;
    }

    std::printf("TEARDOWN_OK\n");
    return 0;
}

int runSessionsRoundTrip(const QString& imagePath)
{
    int expectedFiles = 0;
    QString sessionId;
    {
        ScanController writer;
        writer.startScan(imagePath, /*deep=*/false);
        if (!started(writer)) {
            std::fprintf(stderr, "SESSIONS_FAIL scan did not start\n");
            return 1;
        }
        const bool completed = pumpUntil([&] {
            return writer.state() == ScanController::Completed;
        }, 30000);
        if (!completed) {
            std::fprintf(stderr, "SESSIONS_FAIL scan did not complete state=%d\n",
                         static_cast<int>(writer.state()));
            return 1;
        }
        expectedFiles = writer.resultsModel()->totalCount();
        writer.refreshSessions();
        const QVariantList saved = writer.recentSessions();
        if (saved.isEmpty()) {
            std::fprintf(stderr, "SESSIONS_FAIL no saved session recorded\n");
            return 1;
        }
        sessionId = saved.first().toMap().value(QStringLiteral("id")).toString();
        if (sessionId.isEmpty()) {
            std::fprintf(stderr, "SESSIONS_FAIL empty session id\n");
            return 1;
        }
    }

    {
        ScanController reader;
        if (reader.openSession(QStringLiteral("../escape"), false) ||
            reader.openSession(QStringLiteral("."), false) ||
            reader.openSession(QStringLiteral(".."), false)) {
            std::fprintf(stderr, "SESSIONS_FAIL path traversal open was not rejected\n");
            return 1;
        }
        if (reader.deleteSession(QStringLiteral("..\\escape")) ||
            reader.deleteSession(QStringLiteral(".")) ||
            reader.deleteSession(QStringLiteral(".."))) {
            std::fprintf(stderr, "SESSIONS_FAIL path traversal delete was not rejected\n");
            return 1;
        }
        reader.resetRecovery();
        if (reader.recoveryTotal() != 0 || reader.recoveredCount() != 0 || !reader.recoveryError().isEmpty()) {
            std::fprintf(stderr, "SESSIONS_FAIL resetRecovery did not clear recovery state\n");
            return 1;
        }
        reader.searchSourceHexAsync(QStringLiteral("ZZZZ"), true);
        if (reader.hexError().isEmpty()) {
            std::fprintf(stderr, "SESSIONS_FAIL invalid hex pattern was not rejected\n");
            return 1;
        }
        if (!reader.openSession(sessionId, false)) {
            std::fprintf(stderr, "SESSIONS_FAIL failed to reopen saved session %s: %s\n",
                         qPrintable(sessionId), qPrintable(reader.errorMessage()));
            return 1;
        }
        if (reader.resultsModel()->totalCount() != expectedFiles) {
            std::fprintf(stderr, "SESSIONS_FAIL reopened file count mismatch got=%d expected=%d\n",
                         reader.resultsModel()->totalCount(), expectedFiles);
            return 1;
        }
        if (reader.deleteSession(sessionId)) {
            std::fprintf(stderr, "SESSIONS_FAIL deleting active session should be refused\n");
            return 1;
        }
    }

    ScanController deleter;
    if (!deleter.deleteSession(sessionId)) {
        std::fprintf(stderr, "SESSIONS_FAIL deleteSession returned false\n");
        return 1;
    }
    deleter.refreshSessions();
    for (const QVariant& item : deleter.recentSessions()) {
        if (item.toMap().value(QStringLiteral("id")).toString() == sessionId) {
            std::fprintf(stderr, "SESSIONS_FAIL deleted session still listed\n");
            return 1;
        }
    }

    std::printf("SESSIONS_OK files=%d\n", expectedFiles);
    return 0;
}

int runHexInterpreterAndCsv()
{
    int failures = 0;
    const auto check = [&failures](bool ok, const char* name, const QString& detail = QString()) {
        if (!ok) {
            std::fprintf(stderr, "HEX_CSV_FAIL %s detail=%s\n", name, qPrintable(detail));
            ++failures;
        }
    };

    auto findRow = [](const QVariantList& rows, const QString& label) -> QString {
        for (const QVariant& item : rows) {
            const QVariantMap m = item.toMap();
            if (m.value(QStringLiteral("label")).toString() == label) {
                return m.value(QStringLiteral("value")).toString();
            }
        }
        return QString();
    };

    // 1. Live Data Interpreter: boundary & negative offset checks.
    check(byteback::shell::decodeDataInterpreter(QByteArray(), 0).isEmpty(), "empty-buffer");
    check(byteback::shell::decodeDataInterpreter(QByteArray(4, '\x01'), -1).isEmpty(), "negative-offset");
    check(byteback::shell::decodeDataInterpreter(QByteArray(4, '\x01'), 4).isEmpty(), "oob-offset");

    // 2. Live Data Interpreter: LE/BE integer decoding on asymmetric 8-byte pattern.
    {
        const unsigned char raw[8] = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08};
        const QByteArray buf(reinterpret_cast<const char*>(raw), 8);
        const QVariantList rows = byteback::shell::decodeDataInterpreter(buf, 0);
        check(rows.size() == 14, "row-count", QString::number(rows.size()));
        check(findRow(rows, QStringLiteral("Int8 / UInt8")) == QStringLiteral("1 / 1 (0x01)"),
              "int8", findRow(rows, QStringLiteral("Int8 / UInt8")));
        check(findRow(rows, QStringLiteral("Int16 LE / BE")) == QStringLiteral("513 / 258"),
              "int16", findRow(rows, QStringLiteral("Int16 LE / BE")));
        check(findRow(rows, QStringLiteral("UInt16 LE / BE")) == QStringLiteral("513 / 258"),
              "uint16", findRow(rows, QStringLiteral("UInt16 LE / BE")));
        check(findRow(rows, QStringLiteral("Int32 LE / BE")) == QStringLiteral("67305985 / 16909060"),
              "int32", findRow(rows, QStringLiteral("Int32 LE / BE")));
        check(findRow(rows, QStringLiteral("UInt32 LE / BE")) == QStringLiteral("67305985 / 16909060"),
              "uint32", findRow(rows, QStringLiteral("UInt32 LE / BE")));
        check(findRow(rows, QStringLiteral("Int64 LE / BE")) ==
                  QStringLiteral("578437695752307201 / 72623859790382856"),
              "int64", findRow(rows, QStringLiteral("Int64 LE / BE")));
        check(findRow(rows, QStringLiteral("UInt64 LE / BE")) ==
                  QStringLiteral("578437695752307201 / 72623859790382856"),
              "uint64", findRow(rows, QStringLiteral("UInt64 LE / BE")));
    }

    // 3. Signed negative values + short tail boundary (2 bytes remaining).
    {
        const unsigned char raw[3] = {0xAA, 0xFF, 0xFE};
        const QByteArray buf(reinterpret_cast<const char*>(raw), 3);
        const QVariantList rows = byteback::shell::decodeDataInterpreter(buf, 1);
        check(findRow(rows, QStringLiteral("Int8 / UInt8")) == QStringLiteral("-1 / 255 (0xFF)"),
              "signed-int8", findRow(rows, QStringLiteral("Int8 / UInt8")));
        check(findRow(rows, QStringLiteral("Int16 LE / BE")) == QStringLiteral("-257 / -2"),
              "signed-int16", findRow(rows, QStringLiteral("Int16 LE / BE")));
        check(findRow(rows, QStringLiteral("UInt16 LE / BE")) == QStringLiteral("65279 / 65534"),
              "unsigned-uint16", findRow(rows, QStringLiteral("UInt16 LE / BE")));
        check(findRow(rows, QStringLiteral("Int32 LE / BE")) == QStringLiteral("—"),
              "short-int32", findRow(rows, QStringLiteral("Int32 LE / BE")));
        check(findRow(rows, QStringLiteral("Windows FILETIME UTC")) == QStringLiteral("—"),
              "short-filetime", findRow(rows, QStringLiteral("Windows FILETIME UTC")));
    }

    // 4. Float32 LE (1.5f) & Float64 LE (-3.25).
    {
        const unsigned char f32raw[4] = {0x00, 0x00, 0xC0, 0x3F};
        const QVariantList r32 = byteback::shell::decodeDataInterpreter(
            QByteArray(reinterpret_cast<const char*>(f32raw), 4), 0);
        check(findRow(r32, QStringLiteral("Float32 LE")) == QStringLiteral("1.5"),
              "float32", findRow(r32, QStringLiteral("Float32 LE")));

        const unsigned char f64raw[8] = {0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0A, 0xC0};
        const QVariantList r64 = byteback::shell::decodeDataInterpreter(
            QByteArray(reinterpret_cast<const char*>(f64raw), 8), 0);
        check(findRow(r64, QStringLiteral("Float64 LE")) == QStringLiteral("-3.25"),
              "float64", findRow(r64, QStringLiteral("Float64 LE")));
    }

    // 5. Timestamps: Unix32 UTC, Windows FILETIME UTC, DOS Date/Time.
    {
        // 2024-01-01 00:00:00 UTC = 1704067200 = 0x65920080 (LE: 80 00 92 65)
        const unsigned char u32ts[4] = {0x80, 0x00, 0x92, 0x65};
        const QVariantList ru = byteback::shell::decodeDataInterpreter(
            QByteArray(reinterpret_cast<const char*>(u32ts), 4), 0);
        check(findRow(ru, QStringLiteral("Unix32 UTC")) == QStringLiteral("2024-01-01 00:00:00 UTC"),
              "unix32", findRow(ru, QStringLiteral("Unix32 UTC")));

        // 2024-01-01 00:00:00 UTC FILETIME = 133485408000000000ULL
        const uint64_t ft = 133485408000000000ULL;
        unsigned char ftBytes[8]{};
        for (int i = 0; i < 8; ++i) {
            ftBytes[i] = static_cast<unsigned char>((ft >> (i * 8)) & 0xFFu);
        }
        const QVariantList rft = byteback::shell::decodeDataInterpreter(
            QByteArray(reinterpret_cast<const char*>(ftBytes), 8), 0);
        check(findRow(rft, QStringLiteral("Windows FILETIME UTC")) == QStringLiteral("2024-01-01 00:00:00 UTC"),
              "filetime", findRow(rft, QStringLiteral("Windows FILETIME UTC")));

        // DOS Date/Time: 2024-03-15 14:30:20 -> time=0x73CA, date=0x586F
        const unsigned char dosBytes[4] = {0xCA, 0x73, 0x6F, 0x58};
        const QVariantList rdos = byteback::shell::decodeDataInterpreter(
            QByteArray(reinterpret_cast<const char*>(dosBytes), 4), 0);
        check(findRow(rdos, QStringLiteral("DOS Date/Time")) == QStringLiteral("2024-03-15 14:30:20"),
              "dos-datetime", findRow(rdos, QStringLiteral("DOS Date/Time")));
    }

    // 6. UTF-8 and UTF-16LE decoding.
    {
        const QByteArray u8("Hi\0rest", 7);
        const QVariantList r8 = byteback::shell::decodeDataInterpreter(u8, 0);
        check(findRow(r8, QStringLiteral("UTF-8")) == QStringLiteral("Hi"),
              "utf8", findRow(r8, QStringLiteral("UTF-8")));

        const unsigned char u16[6] = {0x41, 0x00, 0x42, 0x00, 0x00, 0x00};
        const QVariantList r16 = byteback::shell::decodeDataInterpreter(
            QByteArray(reinterpret_cast<const char*>(u16), 6), 0);
        check(findRow(r16, QStringLiteral("UTF-16LE")) == QStringLiteral("AB"),
              "utf16le", findRow(r16, QStringLiteral("UTF-16LE")));
    }

    // 7. PreviewGate::SessionReadLease cancellation & token semantics.
    {
        byteback::shell::PreviewGate gate;
        {
            const auto emptyLease = gate.acquire();
            check(!emptyLease.valid() && emptyLease.session() == nullptr, "lease-unbound");
        }
        auto* dummy = reinterpret_cast<bb_scan_session*>(static_cast<uintptr_t>(0x1234));
        gate.bind(dummy);
        {
            const auto liveLease = gate.acquire();
            check(liveLease.valid(), "lease-bound-valid");
            check(liveLease.session() == dummy, "lease-bound-session");
            check(liveLease.token() == 1, "lease-bound-token", QString::number(liveLease.token()));
            check(!liveLease.isCancelled(), "lease-not-cancelled");
            gate.cancelled.store(true, std::memory_order_release);
            check(liveLease.isCancelled(), "lease-cancelled-mid-hold");
            check(!liveLease.valid(), "lease-invalid-after-cancel");
        }
        gate.unbind();
        {
            const auto afterUnbind = gate.acquire();
            check(!afterUnbind.valid() && afterUnbind.session() == nullptr, "lease-after-unbind");
            check(afterUnbind.token() == 2, "lease-unbind-token", QString::number(afterUnbind.token()));
        }
    }

    // 8. exportJsonTableToCsv: mobile, duplicates, space + RFC 4180 + formula injection neutralization.
    QTemporaryDir tmp;
    check(tmp.isValid(), "temp-dir");
    if (tmp.isValid()) {
        ScanController controller;
        controller.setSourceSelection(QStringLiteral(""), QStringLiteral(""));

        // Mobile (live + deleted + formula triggers =, +, -, @ + comma/quote escaping)
        const QString mobileJson = QStringLiteral(
            R"({"kind":"ios_sms","live":[{"type":"sms","contact":"+15551234","text":"=CMD|' /C calc'!A0, \"hi\"","timestamp":1704067200}],"deleted":[{"source":"freeblock","contact":"@admin","fields":["-2+3","secret"]}]})");
        const QString mobileCsv = tmp.filePath(QStringLiteral("mobile.csv"));
        const QString mobileErr = controller.exportJsonTableCsv(mobileJson, QStringLiteral("mobile"), mobileCsv);
        check(mobileErr.isEmpty(), "mobile-export", mobileErr);
        QFile mf(mobileCsv);
        check(mf.open(QIODevice::ReadOnly | QIODevice::Text), "mobile-open");
        const QString mobileBody = QString::fromUtf8(mf.readAll());
        check(mobileBody.startsWith(QStringLiteral("status,source,contact,text,timestamp\n")), "mobile-header", mobileBody);
        check(mobileBody.contains(QStringLiteral("'+15551234")), "mobile-plus-escaped", mobileBody);
        check(mobileBody.contains(QStringLiteral("\"'=CMD|' /C calc'!A0, \"\"hi\"\"\"")), "mobile-eq-rfc4180", mobileBody);
        check(mobileBody.contains(QStringLiteral("'@admin")), "mobile-at-escaped", mobileBody);
        check(mobileBody.contains(QStringLiteral("'-2+3 | secret")), "mobile-minus-escaped", mobileBody);

        // Duplicates
        const QString dupJson = QStringLiteral(
            R"({"totalGroups":1,"groups":[{"sha256":"deadbeef","size":4096,"files":["=evil.xlsx","C:/safe/a,b.txt"]}]})");
        const QString dupCsv = tmp.filePath(QStringLiteral("dups.csv"));
        QString dupErr;
        check(byteback::shell::exportJsonTableToCsv(dupJson, QStringLiteral("duplicates"), dupCsv, dupErr),
              "dup-export", dupErr);
        QFile df(dupCsv);
        check(df.open(QIODevice::ReadOnly | QIODevice::Text), "dup-open");
        const QString dupBody = QString::fromUtf8(df.readAll());
        check(dupBody.startsWith(QStringLiteral("group,hash,size,path\n")), "dup-header", dupBody);
        check(dupBody.contains(QStringLiteral("1,deadbeef,4096,'=evil.xlsx\n")), "dup-formula", dupBody);
        check(dupBody.contains(QStringLiteral("1,deadbeef,4096,\"C:/safe/a,b.txt\"\n")), "dup-comma", dupBody);

        // Space
        const QString spaceJson = QStringLiteral(
            R"({"totalBytes":1000,"folders":[{"name":"=Videos","bytes":500,"files":12},{"name":"Docs","bytes":500,"files":8}]})");
        const QString spaceCsv = tmp.filePath(QStringLiteral("space.csv"));
        QString spaceErr;
        check(byteback::shell::exportJsonTableToCsv(spaceJson, QStringLiteral("space"), spaceCsv, spaceErr),
              "space-export", spaceErr);
        QFile sf(spaceCsv);
        check(sf.open(QIODevice::ReadOnly | QIODevice::Text), "space-open");
        const QString spaceBody = QString::fromUtf8(sf.readAll());
        check(spaceBody.startsWith(QStringLiteral("path,bytes,files,percent\n")), "space-header", spaceBody);
        check(spaceBody.contains(QStringLiteral("'=Videos,500,12,50.00\n")), "space-row", spaceBody);

        // Negative / adversarial cases
        QString negErr;
        check(!byteback::shell::exportJsonTableToCsv(QStringLiteral("{bad json"), QStringLiteral("mobile"),
                                                     tmp.filePath(QStringLiteral("bad.csv")), negErr) && !negErr.isEmpty(),
              "invalid-json-rejected");
        check(!byteback::shell::exportJsonTableToCsv(mobileJson, QStringLiteral("unknown"),
                                                     tmp.filePath(QStringLiteral("bad2.csv")), negErr) && !negErr.isEmpty(),
              "unknown-kind-rejected");
        check(!byteback::shell::exportJsonTableToCsv(mobileJson, QStringLiteral("mobile"),
                                                     tmp.filePath(QStringLiteral("bad.csv:ads")), negErr) && !negErr.isEmpty(),
              "ads-filename-rejected");
        check(!byteback::shell::exportJsonTableToCsv(mobileJson, QStringLiteral("mobile"),
                                                     tmp.filePath(QStringLiteral("no_such_dir/out.csv")), negErr) && !negErr.isEmpty(),
              "missing-dir-rejected");

        // setSourceSelection & inspectHexByte while Idle
        controller.setSourceSelection(QStringLiteral("C:/evidence/disk.img"), QStringLiteral("Evidence Disk"));
        check(controller.sourceId() == QStringLiteral("C:/evidence/disk.img"), "source-selection-id");
        check(controller.sourceLabel() == QStringLiteral("Evidence Disk"), "source-selection-label");
        controller.inspectHexByte(16);
        check(controller.hexCursorOffset() == 0 && controller.hexInterpreterRows().isEmpty(),
              "inspect-empty-page");
    }

    if (failures != 0) {
        return 1;
    }
    std::printf("HEX_INTERPRETER_AND_CSV_OK\n");
    return 0;
}

} // namespace

int main(int argc, char* argv[])
{
    QCoreApplication app(argc, argv);
    QTemporaryDir sessionsScratch;
    if (sessionsScratch.isValid()) {
        qputenv("BYTEBACK_SESSIONS_DIR", sessionsScratch.path().toUtf8());
    }
    if (argc != 3) {
        std::fprintf(stderr, "usage: scan_controller_lifecycle <event-ordering|db-placement|pause-cancel|pause-resume-reset|teardown> <image>\n");
        return 2;
    }

    const std::string mode = argv[1];
    const QString imagePath = QString::fromUtf8(argv[2]);
    if (mode == "local-path") {
        ScanController controller;
        const QUrl unc(QStringLiteral("file://server/share/A%20B%23"));
        const QString path = controller.localPath(unc);
        if (path == QStringLiteral("//server/share/A B#") &&
            controller.localFileUrl(path) == unc &&
            controller.localPath(QUrl(QStringLiteral("https://server/share"))).isEmpty()) {
            return 0;
        }
        std::fprintf(stderr, "file URL round trip failed: %s\n", qPrintable(path));
        return 1;
    }
    if (mode == "diagnostics-export") {
        ScanController controller;
        QTemporaryDir dir;
        if (!dir.isValid()) return 1;
        const auto report = QUrl::fromLocalFile(dir.filePath(QStringLiteral("report.txt")));
        const auto stream = QUrl::fromLocalFile(dir.filePath(QStringLiteral("report.txt:extra.txt")));
        return controller.saveDiagnostics(report) && !controller.saveDiagnostics(report) &&
               !controller.saveDiagnostics(stream) ? 0 : 1;
    }
    if (mode == "event-ordering") {
        return runEventOrdering();
    }
    if (mode == "db-placement") {
        return runDbPlacement();
    }
    if (mode == "pause-cancel") {
        return runPauseCancel(imagePath);
    }
    if (mode == "pause-resume-reset") {
        return runPauseResumeReset(imagePath);
    }
    if (mode == "teardown") {
        return runMidScanTeardown(imagePath);
    }
    if (mode == "sessions") {
        return runSessionsRoundTrip(imagePath);
    }
    if (mode == "hex-interpreter-and-csv") {
        return runHexInterpreterAndCsv();
    }
    std::fprintf(stderr, "unknown mode: %s\n", mode.c_str());
    return 2;
}
