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
};

int runEventOrdering()
{
    EventProbeController ordered;
    ordered.handleScanEvent(BB_SCAN_EVENT_PAUSED, QString());
    ordered.handleScanEvent(BB_SCAN_EVENT_STOPPED, QString());
    if (ordered.state() != ScanController::Idle) {
        std::fprintf(stderr, "EVENT_ORDERING_FAIL paused-then-stopped state=%d\n",
                     static_cast<int>(ordered.state()));
        return 1;
    }

    EventProbeController inverted;
    inverted.handleScanEvent(BB_SCAN_EVENT_STOPPED, QString());
    inverted.handleScanEvent(BB_SCAN_EVENT_PAUSED, QString());
    if (inverted.state() != ScanController::Idle) {
        std::fprintf(stderr, "EVENT_ORDERING_FAIL stopped-then-paused state=%d\n",
                     static_cast<int>(inverted.state()));
        return 1;
    }

    EventProbeController completed;
    completed.handleScanEvent(BB_SCAN_EVENT_COMPLETED, QString());
    completed.handleScanEvent(BB_SCAN_EVENT_PAUSED, QString());
    if (completed.state() != ScanController::Completed) {
        std::fprintf(stderr, "EVENT_ORDERING_FAIL completed-then-paused state=%d\n",
                     static_cast<int>(completed.state()));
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
        std::fprintf(stderr, "usage: scan_controller_lifecycle <event-ordering|pause-cancel|pause-resume-reset|teardown> <image>\n");
        return 2;
    }

    const std::string mode = argv[1];
    const QString imagePath = QString::fromUtf8(argv[2]);
    if (mode == "event-ordering") {
        return runEventOrdering();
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
