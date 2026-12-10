#include <QAbstractItemModel>
#include <QCoreApplication>
#include <QEventLoop>
#include <QTimer>

#include <cstdio>
#include <functional>
#include <string>

#include "scan_controller.h"

namespace {

constexpr int kExpectedFiles = 2500;

class EventProbeController : public ScanController
{
public:
    using ScanController::handleScanEvent;
    using ScanController::deliverFacadeMessage;
    using ScanController::FacadeMessage;

    void deliverRows(int count, uint64_t firstId)
    {
        FacadeMessage message;
        message.type = FacadeMessage::Type::Results;
        for (int i = 0; i < count; ++i) {
            ResultsModel::Row row;
            row.fileId = firstId + static_cast<uint64_t>(i);
            row.path = QStringLiteral("/img");
            row.name = QStringLiteral("F%1").arg(row.fileId);
            row.sizeBytes = 1;
            message.rows.push_back(row);
        }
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
        resumed.deliverRows(3, 1);
        resumed.deliverEvent(BB_SCAN_EVENT_PAUSED);
        resumed.deliverEvent(BB_SCAN_EVENT_RESET);
        check(resumed.resultsModel()->rowCount() == 0,
              "reset-after-paused rows", resumed.resultsModel()->rowCount());
        check(resumed.filesFound() == 0, "reset-after-paused count", resumed.filesFound());
    }

    // RESET before the terminal event is the generation boundary: rows and
    // the visible count drop, the generation advances.
    {
        EventProbeController preReset;
        const int generationBefore = preReset.resultsModel()->generation();
        preReset.deliverRows(4, 1);
        preReset.deliverEvent(BB_SCAN_EVENT_RESET);
        check(preReset.resultsModel()->rowCount() == 0,
              "preterminal-reset rows", preReset.resultsModel()->rowCount());
        check(preReset.filesFound() == 0,
              "preterminal-reset count", preReset.filesFound());
        check(preReset.resultsModel()->generation() > generationBefore,
              "preterminal-reset generation", preReset.resultsModel()->generation());
    }

    // Post-terminal uniformity: once a terminal event is consumed the scan
    // is over, so every later message — results, RESET, progress, events —
    // is absorbed. Half-absorption is the generation corruption this pins
    // against: dropping RESET while appending post-reset rows would mix two
    // generations of file ids in one model.
    {
        EventProbeController postTerminal;
        postTerminal.deliverRows(3, 1);
        const int rowsAtTerminal = postTerminal.resultsModel()->rowCount();
        const int generationAtTerminal = postTerminal.resultsModel()->generation();
        postTerminal.deliverEvent(BB_SCAN_EVENT_STOPPED);
        postTerminal.deliverEvent(BB_SCAN_EVENT_RESET);
        check(postTerminal.resultsModel()->rowCount() == rowsAtTerminal,
              "postterminal-reset rows", postTerminal.resultsModel()->rowCount());
        check(postTerminal.resultsModel()->generation() == generationAtTerminal,
              "postterminal-reset generation", postTerminal.resultsModel()->generation());
        postTerminal.deliverRows(5, 100);
        check(postTerminal.resultsModel()->rowCount() == rowsAtTerminal,
              "postterminal-results rows", postTerminal.resultsModel()->rowCount());
        check(postTerminal.filesFound() == rowsAtTerminal,
              "postterminal-results count", postTerminal.filesFound());
        const double progressAtTerminal = postTerminal.progress();
        postTerminal.deliverProgress(5, 10);
        check(postTerminal.progress() == progressAtTerminal,
              "postterminal-progress", static_cast<int>(postTerminal.progress() * 100));
    }

    // Pre-terminal rows survive; the terminal event is the cut-off, not the
    // first drop: a batch delivered before STOPPED stays in the model.
    {
        EventProbeController cutoff;
        cutoff.deliverProgress(4, 10);
        cutoff.deliverRows(2, 1);
        cutoff.deliverEvent(BB_SCAN_EVENT_COMPLETED);
        check(cutoff.resultsModel()->rowCount() == 2,
              "preterminal-batch rows", cutoff.resultsModel()->rowCount());
        check(cutoff.state() == ScanController::Completed,
              "preterminal-batch state", static_cast<int>(cutoff.state()));
        check(cutoff.progress() == 1.0,
              "completion-progress", static_cast<int>(cutoff.progress() * 100));
    }

    // The skeleton display is deliberately bounded. Rows beyond the cap stay
    // complete in the scan database, but they must not accumulate in the UI
    // model; the visible count still reports every row the facade streamed.
    {
        constexpr int kExpectedResultsCap = 10000;
        EventProbeController capped;
        capped.deliverRows(kExpectedResultsCap + 7, 1);
        check(capped.resultsModel()->rowCount() == kExpectedResultsCap,
              "results-cap rows", capped.resultsModel()->rowCount());
        check(capped.filesFound() == kExpectedResultsCap + 7,
              "results-cap total count", capped.filesFound());
        check(capped.resultsModel()->totalCount() == kExpectedResultsCap + 7,
              "results-cap model total", capped.resultsModel()->totalCount());
        check(capped.resultsModel()->truncated(), "results-cap truncation flag", 0);
        capped.deliverEvent(BB_SCAN_EVENT_RESET);
        check(capped.resultsModel()->rowCount() == 0,
              "results-cap reset rows", capped.resultsModel()->rowCount());
        check(capped.resultsModel()->totalCount() == 0,
              "results-cap reset total", capped.resultsModel()->totalCount());
        check(!capped.resultsModel()->truncated(), "results-cap reset truncation", 1);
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

void armPauseAtFirstBatch(ScanController& controller, bool& pauseRequested)
{
    QObject::connect(controller.resultsModel(), &QAbstractItemModel::rowsInserted,
                     &controller, [&controller, &pauseRequested](const QModelIndex&, int, int) {
        if (!pauseRequested) {
            pauseRequested = true;
            controller.pause();
        }
    });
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
    int generationChanges = 0;

    QObject::connect(controller.resultsModel(), &ResultsModel::generationChanged,
                     &controller, [&] {
        ++generationChanges;
    });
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
    const int rows = controller.resultsModel()->rowCount();
    if (!pauseRequested || !resumeRequested || !completed ||
        generationChanges < 2 || rows != kExpectedFiles) {
        std::fprintf(stderr,
                     "PAUSE_RESUME_RESET_FAIL pause=%d resume=%d completed=%d generations=%d rows=%d state=%d\n",
                     pauseRequested ? 1 : 0, resumeRequested ? 1 : 0, completed ? 1 : 0,
                     generationChanges, rows, static_cast<int>(controller.state()));
        return 1;
    }

    std::printf("PAUSE_RESUME_RESET_OK rows=%d generations=%d\n", rows, generationChanges);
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
    QObject::connect(controller->resultsModel(), &QAbstractItemModel::rowsInserted,
                     controller, [controller, &teardownRequested](const QModelIndex&, int, int) {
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

} // namespace

int main(int argc, char* argv[])
{
    QCoreApplication app(argc, argv);
    if (argc != 3) {
        std::fprintf(stderr, "usage: scan_controller_lifecycle <event-ordering|db-placement|pause-cancel|pause-resume-reset|teardown> <image>\n");
        return 2;
    }

    const std::string mode = argv[1];
    const QString imagePath = QString::fromUtf8(argv[2]);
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
    std::fprintf(stderr, "unknown mode: %s\n", mode.c_str());
    return 2;
}
