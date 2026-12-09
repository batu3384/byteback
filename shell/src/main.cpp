#include <QEventLoop>
#include <QGuiApplication>
#include <QMetaType>
#include <QQmlApplicationEngine>
#include <QQuickStyle>
#include <QTimer>
#include <QUrl>

#include <cstdio>

#include "drives_model.h"

namespace {

bool firstRowPayloadRoundTripped(const DrivesModel& model)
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

int runSmoke()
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
    if (count > 0 && !firstRowPayloadRoundTripped(model)) {
        std::fprintf(stderr, "SMOKE_FAIL first row payload did not round-trip through the model\n");
        return 1;
    }

    std::printf("drives=%d\nSMOKE_OK\n", count);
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

    // Smoke proves facade linkage and live enumeration without loading QML.
    // QGuiApplication still initializes the platform, so ctest exercises the
    // same offscreen startup path CI depends on. Task 5 extends this contract.
    if (QCoreApplication::arguments().contains(QStringLiteral("--smoke"))) {
        return runSmoke();
    }

    QQmlApplicationEngine engine;
    engine.load(QUrl(QStringLiteral("qrc:/qt/qml/Byteback/qml/Main.qml")));
    if (engine.rootObjects().isEmpty()) {
        return 1;
    }
    return app.exec();
}
