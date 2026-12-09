#include <QEventLoop>
#include <QGuiApplication>
#include <QMetaType>
#include <QQmlApplicationEngine>
#include <QQuickStyle>
#include <QTimer>
#include <QUrl>

#include <cstdio>

#include "drives_model.h"
#include "results_model.h"
#include "scan_controller.h"

namespace {

bool firstDrivePayloadRoundTripped(const DrivesModel& model)
{
    const QModelIndex first = model.index(0, 0);
    const QVariant driveId = model.data(first, DrivesModel::DriveIdRole);
    const QVariant label = model.data(first, DrivesModel::LabelRole);
    const QVariant sizeBytes = model.data(first, DrivesModel::SizeBytesRole);
    const QVariant isRemovable = model.data(first, DrivesModel::IsRemovableRole);
    const QVariant isSystem = model.data(first, DrivesModel::IsSystemRole);

    return driveId.metaType().id() == QMetaType::QString
        && !driveId.toString().isEmpty()
        && label.metaType().id() == QMetaType::QString
        && !label.toString().isEmpty()
        && sizeBytes.metaType().id() == QMetaType::ULongLong
        && isRemovable.metaType().id() == QMetaType::Bool
        && isSystem.metaType().id() == QMetaType::Bool;
}

bool firstResultPayloadRoundTripped(const ResultsModel& model)
{
    const QModelIndex first = model.index(0, 0);
    const QVariant fileId = model.data(first, ResultsModel::FileIdRole);
    const QVariant path = model.data(first, ResultsModel::PathRole);
    const QVariant name = model.data(first, ResultsModel::NameRole);
    const QVariant sizeBytes = model.data(first, ResultsModel::SizeBytesRole);
    const QVariant confidenceTier = model.data(first, ResultsModel::ConfidenceTierRole);
    const QVariant typeTag = model.data(first, ResultsModel::TypeTagRole);

    return fileId.metaType().id() == QMetaType::ULongLong
        && fileId.toULongLong() != 0
        && path.metaType().id() == QMetaType::QString
        && !path.toString().isEmpty()
        && name.metaType().id() == QMetaType::QString
        && name.toString().compare(QStringLiteral("TEST.TXT"), Qt::CaseInsensitive) == 0
        && sizeBytes.metaType().id() == QMetaType::ULongLong
        && sizeBytes.toULongLong() == 11
        && confidenceTier.metaType().id() == QMetaType::Int
        && typeTag.metaType().id() == QMetaType::UInt;
}

bool scanActive(ScanController::State state)
{
    return state == ScanController::Scanning || state == ScanController::Paused;
}

int runDriveSmoke()
{
    DrivesModel model;
    QEventLoop loop;
    QObject::connect(&model, &DrivesModel::enumerationCompleteChanged, &loop, &QEventLoop::quit);
    QTimer::singleShot(5000, &loop, &QEventLoop::quit);
    if (!model.enumerationComplete()) {
        loop.exec();
    }

    if (!model.enumerationComplete()) {
        std::fprintf(stderr, "SMOKE_FAIL drive enumeration timed out\n");
        return 1;
    }
    if (!model.errorString().isEmpty()) {
        std::fprintf(stderr, "SMOKE_FAIL %s\n", qPrintable(model.errorString()));
        return 1;
    }

    const int count = model.rowCount();
    const bool requireDrives = qgetenv("BYTEBACK_SMOKE_REQUIRE_DRIVES") == "1";
    if (requireDrives && count == 0) {
        std::fprintf(stderr, "SMOKE_FAIL no drives enumerated in required-drive mode\n");
        return 1;
    }
    if (count > 0 && !firstDrivePayloadRoundTripped(model)) {
        std::fprintf(stderr, "SMOKE_FAIL first row payload did not round-trip through the model\n");
        return 1;
    }

    std::printf("drives=%d\nSMOKE_OK\n", count);
    std::fflush(stdout);
    return 0;
}

int runScanSmoke(const QString& imagePath)
{
    ScanController controller;
    controller.startScan(imagePath);

    if (scanActive(controller.state())) {
        QEventLoop loop;
        QTimer timeout;
        timeout.setSingleShot(true);
        QObject::connect(&timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
        QObject::connect(&controller, &ScanController::stateChanged, &loop, [&controller, &loop] {
            if (!scanActive(controller.state())) {
                loop.quit();
            }
        });
        timeout.start(20000);
        loop.exec();
    }

    if (controller.state() != ScanController::Completed) {
        if (scanActive(controller.state())) {
            std::fprintf(stderr, "SMOKE_FAIL scan timed out\n");
        } else {
            std::fprintf(stderr, "SMOKE_FAIL scan did not complete (state=%d)\n",
                         static_cast<int>(controller.state()));
        }
        return 1;
    }

    const int files = controller.filesFound();
    if (files != 1) {
        std::fprintf(stderr, "SMOKE_FAIL fixture scan produced %d files, expected 1\n", files);
        return 1;
    }
    if (files != controller.resultsModel()->rowCount()) {
        std::fprintf(stderr, "SMOKE_FAIL result count mismatch\n");
        return 1;
    }
    if (controller.resultsModel()->generation() < 1) {
        std::fprintf(stderr, "SMOKE_FAIL result generation did not advance\n");
        return 1;
    }
    if (!firstResultPayloadRoundTripped(*controller.resultsModel())) {
        std::fprintf(stderr, "SMOKE_FAIL first result payload did not round-trip through the model\n");
        return 1;
    }

    std::printf("SMOKE_OK files=%d\n", files);
    std::fflush(stdout);
    return 0;
}

} // namespace

int main(int argc, char* argv[])
{
    // Qt 6.8.3 ships its Fluent implementation as FluentWinUI3; no "Fluent"
    // style module exists in the pinned toolchain.
    QQuickStyle::setStyle("FluentWinUI3");
    QGuiApplication app(argc, argv);

    // Smoke proves facade linkage without loading QML. With no image argument
    // it exercises live drive enumeration; with an image path it exercises the
    // end-to-end scan pipeline. QGuiApplication still initializes the platform,
    // so ctest exercises the same offscreen startup path CI depends on.
    const QStringList arguments = QCoreApplication::arguments();
    const int smokeIndex = arguments.indexOf(QStringLiteral("--smoke"));
    if (smokeIndex >= 0) {
        if (smokeIndex + 1 < arguments.size()) {
            return runScanSmoke(arguments.at(smokeIndex + 1));
        }
        return runDriveSmoke();
    }

    QQmlApplicationEngine engine;
    engine.load(QUrl(QStringLiteral("qrc:/qt/qml/Byteback/qml/Main.qml")));
    if (engine.rootObjects().isEmpty()) {
        return 1;
    }
    return app.exec();
}
