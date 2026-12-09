#include <QEventLoop>
#include <QGuiApplication>
#include <QQmlApplicationEngine>
#include <QQuickStyle>
#include <QTimer>
#include <QUrl>

#include <cstdio>

#include "byteback_api.h"
#include "drives_model.h"

namespace {

int runSmoke()
{
    const int count = bb_list_drives([](const bb_drive_info*, void*) {}, nullptr);

    if (count < 0) {
        const char* error = bb_last_error();
        std::fprintf(stderr, "SMOKE_FAIL %s\n", error && *error ? error : "drive enumeration failed");
        return 1;
    }

    DrivesModel model;
    bool modelReset = false;
    QEventLoop loop;
    QObject::connect(&model, &QAbstractListModel::modelReset, &loop, [&] {
        modelReset = true;
        loop.quit();
    });
    QTimer::singleShot(5000, &loop, &QEventLoop::quit);
    loop.exec();

    if (!modelReset || model.rowCount() != count) {
        std::fprintf(stderr, "SMOKE_FAIL model rows=%d expected=%d reset=%d\n",
                     model.rowCount(), count, modelReset ? 1 : 0);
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
