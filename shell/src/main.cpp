#include <QDir>
#include <QEventLoop>
#include <QFile>
#include <QFileInfo>
#include <QGuiApplication>
#include <QIcon>
#include <QLockFile>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QMetaType>
#include <QQmlApplicationEngine>
#include <QQmlComponent>
#include <QQmlContext>
#include <QQuickStyle>
#include <QTimer>
#include <QUrl>

#include <cstdio>
#include <cstring>
#include <iterator>
#include <memory>
#include <mutex>
#include <string>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winsvc.h>
#pragma comment(lib, "advapi32.lib")
#endif

#include "app_version.h"
#include "byteback_api.h"
#include "diagnostics.h"
#include "drives_model.h"
#include "health_vault_service.h"
#include "language_manager.h"
#include "preview_provider.h"
#include "results_model.h"
#include "scan_controller.h"
#include "ui_settings.h"

namespace {

// One gate for the process: the scan controller publishes the live session
// through it, and the image provider reads previews through it.
void installPreviewProvider(QQmlApplicationEngine& engine)
{
    static const auto gate = std::make_shared<byteback::shell::PreviewGate>();
    ScanController::bindPreviewGate(gate);
    engine.addImageProvider(QStringLiteral("preview"), new byteback::shell::PreviewImageProvider(gate));
    engine.addImageProvider(QStringLiteral("preview-pdf"), new byteback::shell::PreviewImageProvider(gate, 1));
    engine.addImageProvider(QStringLiteral("preview-video"), new byteback::shell::PreviewImageProvider(gate, 2));
}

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

bool qmlIdentifierChar(char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '$';
}

bool qmlIdentifierAt(const QByteArray& code, int pos, const char* identifier)
{
    const int len = static_cast<int>(std::strlen(identifier));
    if (pos < 0 || pos + len > code.size() ||
        code.mid(pos, len) != QByteArray(identifier, len)) {
        return false;
    }
    const bool before = pos > 0 && qmlIdentifierChar(code.at(pos - 1));
    const bool after = pos + len < code.size() && qmlIdentifierChar(code.at(pos + len));
    return !before && !after;
}

// Replace comments and string contents with spaces, preserving byte positions
// and newlines. The plaintext inventory below is a lexer-level regression
// oracle, not a formatting-sensitive substring count: markup inside strings
// and commented-out examples must not become false Text objects.
QByteArray maskQmlNonCode(const QByteArray& source)
{
    QByteArray out = source;
    bool lineComment = false;
    bool blockComment = false;
    char quote = '\0';
    bool escaped = false;
    for (int i = 0; i < source.size(); ++i) {
        const char c = source.at(i);
        const char next = i + 1 < source.size() ? source.at(i + 1) : '\0';
        if (lineComment) {
            if (c == '\n') lineComment = false;
            else out[i] = ' ';
            continue;
        }
        if (blockComment) {
            if (c == '*' && next == '/') {
                out[i] = out[i + 1] = ' ';
                ++i;
                blockComment = false;
            } else if (c != '\n') {
                out[i] = ' ';
            }
            continue;
        }
        if (quote != '\0') {
            if (escaped) {
                escaped = false;
            } else if (c == '\\') {
                escaped = true;
            } else if (c == quote) {
                quote = '\0';
            }
            if (c != '\n') out[i] = ' ';
            continue;
        }
        if (c == '/' && next == '/') {
            out[i] = out[i + 1] = ' ';
            ++i;
            lineComment = true;
        } else if (c == '/' && next == '*') {
            out[i] = out[i + 1] = ' ';
            ++i;
            blockComment = true;
        } else if (c == '\'' || c == '"') {
            quote = c;
            out[i] = ' ';
        }
    }
    return out;
}

int skipQmlSpace(const QByteArray& code, int pos)
{
    while (pos < code.size() && (code.at(pos) == ' ' || code.at(pos) == '\t' ||
                                 code.at(pos) == '\r' || code.at(pos) == '\n')) {
        ++pos;
    }
    return pos;
}

int matchingQmlBrace(const QByteArray& code, int openPos)
{
    int depth = 0;
    for (int i = openPos; i < code.size(); ++i) {
        if (code.at(i) == '{') ++depth;
        else if (code.at(i) == '}' && --depth == 0) return i;
    }
    return -1;
}

bool directPlainTextFormat(const QByteArray& code, int openPos, int closePos)
{
    int depth = 1;
    for (int i = openPos + 1; i < closePos; ++i) {
        if (code.at(i) == '{') {
            ++depth;
            continue;
        }
        if (code.at(i) == '}') {
            --depth;
            continue;
        }
        if (depth != 1 || !qmlIdentifierAt(code, i, "textFormat")) {
            continue;
        }
        int pos = skipQmlSpace(code, i + static_cast<int>(std::strlen("textFormat")));
        if (pos >= closePos || code.at(pos) != ':') continue;
        pos = skipQmlSpace(code, pos + 1);
        if (!qmlIdentifierAt(code, pos, "Text")) continue;
        pos = skipQmlSpace(code, pos + static_cast<int>(std::strlen("Text")));
        if (pos >= closePos || code.at(pos) != '.') continue;
        pos = skipQmlSpace(code, pos + 1);
        if (qmlIdentifierAt(code, pos, "PlainText")) return true;
    }
    return false;
}

void inventoryTextBlocks(const QByteArray& source, int& textBlocks, int& plainTextBlocks)
{
    textBlocks = 0;
    plainTextBlocks = 0;
    const QByteArray code = maskQmlNonCode(source);
    for (int i = 0; i < code.size(); ++i) {
        if (!qmlIdentifierAt(code, i, "Text")) continue;
        const int openPos = skipQmlSpace(code, i + static_cast<int>(std::strlen("Text")));
        if (openPos >= code.size() || code.at(openPos) != '{') continue;
        const int closePos = matchingQmlBrace(code, openPos);
        if (closePos < 0) continue;
        ++textBlocks;
        if (directPlainTextFormat(code, openPos, closePos)) {
            ++plainTextBlocks;
        }
    }
}

void auditTextFormats(QObject* object, int expectedPlainTextFormat, int& textCount, int& wrongFormatCount)
{
    if (object == nullptr) {
        return;
    }
    const QVariant textFormat = object->property("textFormat");
    if (textFormat.isValid()) {
        ++textCount;
        if (!textFormat.canConvert<int>() || textFormat.toInt() != expectedPlainTextFormat) {
            ++wrongFormatCount;
        }
    }
    // Qt Quick Controls own internal style text objects. Those are toolkit
    // implementation details with static shell-authored labels, not the
    // shell's Main.qml text surface; descending into them would audit the
    // wrong boundary. QObject::inherits intentionally needs no private Qt
    // headers.
    // Text inputs keep their placeholder in an internal text object. That object
    // only ever shows our own static placeholder string, never user data.
    if (object->inherits("QQuickControl") || object->inherits("QQuickTextInput")) {
        return;
    }
    const QObjectList children = object->children();
    for (QObject* child : children) {
        auditTextFormats(child, expectedPlainTextFormat, textCount, wrongFormatCount);
    }
}

// The drive smoke already starts the production binary. Finish it by loading
// the production QML scene too, so CI proves delegate/type/binding
// instantiation rather than only facade linkage. The plaintext audit is the
// CVE-2025-12385 regression pin: hostile device/file strings must never reach
// Qt's styled-text parser.
int runProductionQmlSmoke()
{
    QQmlApplicationEngine engine;
    byteback::shell::UiSettings uiSettings;
    byteback::shell::HealthVaultService healthVault;
    engine.rootContext()->setContextProperty(QStringLiteral("uiSettings"), &uiSettings);
    engine.rootContext()->setContextProperty(QStringLiteral("healthVault"), &healthVault);
    installPreviewProvider(engine);
    engine.load(QUrl(QStringLiteral("qrc:/qt/qml/Byteback/qml/Main.qml")));
    if (engine.rootObjects().isEmpty()) {
        std::fprintf(stderr, "SMOKE_FAIL production QML scene did not instantiate\n");
        return 1;
    }
    if (QCoreApplication::applicationVersion().isEmpty() ||
        !engine.rootObjects().first()->property("title").toString().contains(QCoreApplication::applicationVersion()) ||
        QGuiApplication::windowIcon().isNull()) {
        std::fprintf(stderr, "SMOKE_FAIL application version or icon missing\n");
        return 1;
    }

    // Delegates instantiate lazily, so the live object tree cannot see every
    // production Text item in an offscreen smoke. The source inventory is the
    // precise invariant for those lazy branches: every Text block must carry
    // PlainText explicitly. The runtime object-tree audit below still covers
    // the instantiated scene end to end.
    const QStringList productionQml = {
        QStringLiteral("Main.qml"), QStringLiteral("AppIcon.qml"), QStringLiteral("AppButton.qml"),
        QStringLiteral("AppField.qml"), QStringLiteral("AppCombo.qml"), QStringLiteral("AppCheck.qml"),
        QStringLiteral("AppSwitch.qml"), QStringLiteral("AppProgress.qml"), QStringLiteral("AppSegmented.qml"),
        QStringLiteral("AppNotice.qml"), QStringLiteral("StatusBadge.qml"),
        QStringLiteral("StepBar.qml"), QStringLiteral("DrivePage.qml"), QStringLiteral("ScanTypePage.qml"),
        QStringLiteral("ScanningPage.qml"), QStringLiteral("ResultsPage.qml"), QStringLiteral("PreviewPane.qml"),
        QStringLiteral("RecoveryPage.qml"), QStringLiteral("SessionsPage.qml"), QStringLiteral("MediaRepairPage.qml"),
        QStringLiteral("ExpertPage.qml"),
        QStringLiteral("ExpertDrivePage.qml"), QStringLiteral("ExpertResultsPage.qml"),
        QStringLiteral("ExpertImagePage.qml"), QStringLiteral("RaidPage.qml"),
        QStringLiteral("RemoteConnectDialog.qml")};
    int declaredTexts = 0;
    int plaintextTexts = 0;
    for (const QString& name : productionQml) {
        QFile qmlSource(QStringLiteral(":/qt/qml/Byteback/qml/") + name);
        if (!qmlSource.open(QIODevice::ReadOnly)) {
            std::fprintf(stderr, "SMOKE_FAIL production QML source unavailable for plaintext audit: %s\n",
                         qPrintable(name));
            return 1;
        }
        int declared = 0;
        int plain = 0;
        inventoryTextBlocks(qmlSource.readAll(), declared, plain);
        declaredTexts += declared;
        plaintextTexts += plain;
    }
    if (declaredTexts < 10 || declaredTexts != plaintextTexts) {
        std::fprintf(stderr, "SMOKE_FAIL plaintext source inventory text=%d plaintext=%d\n",
                     declaredTexts, plaintextTexts);
        return 1;
    }

    QQmlComponent hostileComponent(&engine);
    const QByteArray hostileQml = R"qml(import QtQuick
Text {
    width: 360
    wrapMode: Text.WrapAnywhere
    textFormat: Text.PlainText
    text: '<img src="x" width="2000000000">'
}
)qml";
    hostileComponent.setData(hostileQml, QUrl(QStringLiteral("qrc:/byteback-hostile-probe.qml")));
    if (hostileComponent.isError()) {
        std::fprintf(stderr, "SMOKE_FAIL hostile plaintext probe did not compile\n");
        return 1;
    }
    std::unique_ptr<QObject> hostileText(hostileComponent.create());
    if (!hostileText) {
        std::fprintf(stderr, "SMOKE_FAIL hostile plaintext probe did not instantiate\n");
        return 1;
    }
    const QString hostileString = QStringLiteral("<img src=\"x\" width=\"2000000000\">");
    if (hostileText->property("text").toString() != hostileString) {
        std::fprintf(stderr, "SMOKE_FAIL hostile probe text did not remain literal\n");
        return 1;
    }
    const QVariant plainTextFormat = hostileText->property("textFormat");
    if (!plainTextFormat.isValid() || !plainTextFormat.canConvert<int>()) {
        std::fprintf(stderr, "SMOKE_FAIL plaintext probe format did not round-trip\n");
        return 1;
    }

    int textCount = 0;
    int wrongFormatCount = 0;
    for (QObject* root : engine.rootObjects()) {
        auditTextFormats(root, plainTextFormat.toInt(), textCount, wrongFormatCount);
    }
    // Pages after the first are created on navigation, so each one is
    // instantiated here with the arguments its navigation supplies.
    ScanController probeScan;
    DrivesModel probeDrives;
    const QVariant scanArg = QVariant::fromValue(&probeScan);
    const std::vector<std::pair<QString, QVariantMap>> pages = {
        {QStringLiteral("DrivePage.qml"),
         {{QStringLiteral("drives"), QVariant::fromValue(&probeDrives)}, {QStringLiteral("scan"), scanArg}}},
        {QStringLiteral("ScanTypePage.qml"),
         {{QStringLiteral("scan"), scanArg}, {QStringLiteral("driveId"), QStringLiteral("probe")},
          {QStringLiteral("driveLabel"), QStringLiteral("probe")}, {QStringLiteral("isSsd"), -1},
          {QStringLiteral("encryption"), 0}}},
        {QStringLiteral("ScanningPage.qml"), {{QStringLiteral("scan"), scanArg}}},
        {QStringLiteral("ResultsPage.qml"), {{QStringLiteral("scan"), scanArg}}},
        {QStringLiteral("RecoveryPage.qml"), {{QStringLiteral("scan"), scanArg}}},
        {QStringLiteral("SessionsPage.qml"), {{QStringLiteral("scan"), scanArg}}},
        {QStringLiteral("ExpertDrivePage.qml"), {{QStringLiteral("scan"), scanArg}}},
        {QStringLiteral("ExpertResultsPage.qml"), {{QStringLiteral("scan"), scanArg}}},
        {QStringLiteral("ExpertImagePage.qml"), {{QStringLiteral("scan"), scanArg}}},
        {QStringLiteral("RaidPage.qml"), {{QStringLiteral("scan"), scanArg}}},
        {QStringLiteral("ExpertPage.qml"),
         {{QStringLiteral("scan"), scanArg},
          {QStringLiteral("row"), QVariantMap{{QStringLiteral("fileId"), 1},
                                              {QStringLiteral("path"), QStringLiteral("probe")}}}}},
        {QStringLiteral("PreviewPane.qml"),
         {{QStringLiteral("row"), QVariantMap{{QStringLiteral("fileId"), 1},
                                              {QStringLiteral("name"), QStringLiteral("probe")},
                                              {QStringLiteral("path"), QStringLiteral("probe")},
                                              {QStringLiteral("sizeBytes"), 0}}},
          {QStringLiteral("generation"), 0}}},
    };
    for (const auto& [name, props] : pages) {
        QQmlComponent component(&engine, QUrl(QStringLiteral("qrc:/qt/qml/Byteback/qml/") + name));
        std::unique_ptr<QObject> page(component.createWithInitialProperties(props, engine.rootContext()));
        if (!page) {
            std::fprintf(stderr, "SMOKE_FAIL %s did not instantiate: %s\n", qPrintable(name),
                         qPrintable(component.errorString()));
            return 1;
        }
        auditTextFormats(page.get(), plainTextFormat.toInt(), textCount, wrongFormatCount);
    }
    QCoreApplication::processEvents();

    // Delegates instantiate lazily, so this is a non-vacuity floor for the
    // live tree rather than the full visual inventory audited above.
    if (textCount < 5) {
        std::fprintf(stderr, "SMOKE_FAIL production text inventory missing (count=%d)\n", textCount);
        return 1;
    }
    if (wrongFormatCount != 0) {
        std::fprintf(stderr, "SMOKE_FAIL %d production Text items are not plaintext\n", wrongFormatCount);
        return 1;
    }

    std::printf("QML_SMOKE_OK text=%d\n", textCount);
    return 0;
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
    if (qgetenv("BYTEBACK_SMOKE_REQUIRE_PHYSICAL_READ") == "1") {
        const QByteArray source = model.index(0, 0).data(DrivesModel::DriveIdRole).toString().toUtf8();
        if (bb_detect_encryption(source.constData()) < 0) {
            std::fprintf(stderr, "SMOKE_FAIL physical read: %s\n", bb_last_error());
            return 1;
        }
    }
    if (runProductionQmlSmoke() != 0) {
        return 1;
    }

    std::printf("drives=%d\nSMOKE_OK\n", count);
    std::fflush(stdout);
    return 0;
}

// Polls until done() holds or ms elapse; returns whether done() holds at the end.
template <typename Done>
bool waitUntil(Done done, int ms)
{
    QEventLoop loop;
    QTimer poll;
    poll.setInterval(20);
    QObject::connect(&poll, &QTimer::timeout, &loop, [&] {
        if (done()) {
            loop.quit();
        }
    });
    QTimer limit;
    limit.setSingleShot(true);
    QObject::connect(&limit, &QTimer::timeout, &loop, &QEventLoop::quit);
    poll.start();
    limit.start(ms);
    loop.exec();
    return done();
}

int runScanSmoke(const QString& imagePath)
{
    QTemporaryDir sessionsTemp;
    if (sessionsTemp.isValid()) {
        qputenv("BYTEBACK_SESSIONS_DIR", sessionsTemp.path().toUtf8());
    }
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
    controller.resultsModel()->reload();
    if (files != controller.resultsModel()->rowCount()) {
        std::fprintf(stderr, "SMOKE_FAIL result count mismatch\n");
        return 1;
    }
    if (!firstResultPayloadRoundTripped(*controller.resultsModel())) {
        std::fprintf(stderr, "SMOKE_FAIL first result payload did not round-trip through the model\n");
        return 1;
    }

    // Recovery through the facade: select the fixture's file, recover it into a
    // scratch folder, and check the bytes that landed on disk.
    QTemporaryDir destination;
    if (!destination.isValid()) {
        std::fprintf(stderr, "SMOKE_FAIL recovery folder unavailable\n");
        return 1;
    }
    controller.resultsModel()->setPageSelected(true);
    controller.startRecovery(destination.path());
    if (controller.recoveryRunning()) {
        QEventLoop loop;
        QTimer timeout;
        timeout.setSingleShot(true);
        QObject::connect(&timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
        QObject::connect(&controller, &ScanController::recoveryChanged, &loop, [&controller, &loop] {
            if (!controller.recoveryRunning()) {
                loop.quit();
            }
        });
        timeout.start(20000);
        loop.exec();
    }
    if (controller.recoveryRunning() || controller.recoveredCount() != 1) {
        std::fprintf(stderr, "SMOKE_FAIL recovery recovered %d of %d\n", controller.recoveredCount(),
                     controller.recoveryTotal());
        return 1;
    }
    const QFileInfoList recoveredFiles = QDir(destination.path()).entryInfoList(QDir::Files);
    if (recoveredFiles.size() != 1 || recoveredFiles.first().size() != 11) {
        std::fprintf(stderr, "SMOKE_FAIL recovered file missing or wrong size (files=%lld)\n",
                     static_cast<long long>(recoveredFiles.size()));
        return 1;
    }

    // Expert view through the facade: CSV export, activity log check and raw bytes.
    QTemporaryDir exportDir;
    const QString csvPath = controller.exportResultsCsv(exportDir.path());
    QFile csv(csvPath);
    if (csvPath.isEmpty() || !csv.open(QIODevice::ReadOnly | QIODevice::Text)) {
        std::fprintf(stderr, "SMOKE_FAIL results CSV export failed\n");
        return 1;
    }
    const QStringList csvLines = QString::fromUtf8(csv.readAll()).split(QLatin1Char('\n'), Qt::SkipEmptyParts);
    if (csvLines.size() != 2 || !csvLines.value(0).startsWith(QStringLiteral("fileId,name,path"))) {
        std::fprintf(stderr, "SMOKE_FAIL results CSV has %lld lines\n", static_cast<long long>(csvLines.size()));
        return 1;
    }
    if (!controller.verifyActivityLog().startsWith(QStringLiteral("Activity log verified"))) {
        std::fprintf(stderr, "SMOKE_FAIL activity log did not verify\n");
        return 1;
    }
    const QString reportPath = controller.writeReport(exportDir.path());
    QFile report(reportPath);
    if (reportPath.isEmpty() || !report.open(QIODevice::ReadOnly | QIODevice::Text) ||
        !QString::fromUtf8(report.readAll()).contains(QStringLiteral("<table>"))) {
        std::fprintf(stderr, "SMOKE_FAIL report did not write\n");
        return 1;
    }
    const qulonglong fileId = controller.resultsModel()->rowAt(0).value(QStringLiteral("fileId")).toULongLong();
    if (!controller.hexDump(fileId).startsWith(QStringLiteral("00000000  "))) {
        std::fprintf(stderr, "SMOKE_FAIL raw bytes view did not produce a dump\n");
        return 1;
    }

    QEventLoop driveLoop;
    QTimer driveTimeout;
    driveTimeout.setSingleShot(true);
    QObject::connect(&driveTimeout, &QTimer::timeout, &driveLoop, &QEventLoop::quit);
    QObject::connect(&controller, &ScanController::driveInfoChanged, &driveLoop, [&controller, &driveLoop] {
        if (!controller.driveInfoLoading()) {
            driveLoop.quit();
        }
    });
    controller.loadDriveInfo();
    driveTimeout.start(20000);
    driveLoop.exec();
    if (controller.driveInfoLoading() || !controller.health().contains(QStringLiteral("error"))) {
        std::fprintf(stderr, "SMOKE_FAIL drive details did not load for an image source\n");
        return 1;
    }

    controller.searchContent(QStringLiteral("IEND"), false);
    QEventLoop contentLoop;
    QTimer contentTimeout;
    contentTimeout.setSingleShot(true);
    QObject::connect(&contentTimeout, &QTimer::timeout, &contentLoop, &QEventLoop::quit);
    QObject::connect(&controller, &ScanController::contentChanged, &contentLoop, [&controller, &contentLoop] {
        if (!controller.contentSearching()) {
            contentLoop.quit();
        }
    });
    contentTimeout.start(20000);
    contentLoop.exec();
    if (controller.contentSearching() || !controller.contentError().isEmpty()) {
        std::fprintf(stderr, "SMOKE_FAIL content search: %s\n", controller.contentError().toUtf8().constData());
        return 1;
    }

    const QString imageCopy = exportDir.path() + QStringLiteral("/smoke-image.img");
    controller.tools()->startImage(imagePath, imageCopy, false);
    if (!waitUntil([&] { return !controller.tools()->imageRunning(); }, 60000) ||
        controller.tools()->imageState() != 1 || QFileInfo(imageCopy).size() != QFileInfo(imagePath).size()) {
        std::fprintf(stderr, "SMOKE_FAIL image copy: state=%d error=%s\n", controller.tools()->imageState(),
                     controller.tools()->imageError().toUtf8().constData());
        return 1;
    }
    controller.tools()->findLostPartitions(imagePath);
    if (!waitUntil([&] { return !controller.tools()->lostSearching(); }, 120000) ||
        !controller.tools()->lostError().isEmpty()) {
        std::fprintf(stderr, "SMOKE_FAIL lost partition search: %s\n",
                     controller.tools()->lostError().toUtf8().constData());
        return 1;
    }

    controller.tools()->detectRaid(QStringList{imagePath, imagePath});
    if (!waitUntil([&] { return !controller.tools()->raidSearching(); }, 120000) ||
        !controller.tools()->raidError().isEmpty() || !controller.tools()->raidReport().contains(QStringLiteral("valid"))) {
        std::fprintf(stderr, "SMOKE_FAIL RAID check: %s\n", controller.tools()->raidError().toUtf8().constData());
        return 1;
    }

    std::printf("SMOKE_OK files=%d recovered=%d\n", files, controller.recoveredCount());
    std::fflush(stdout);
    return 0;
}

#ifdef _WIN32
constexpr wchar_t kVaultServiceName[] = L"BytebackVaultService";
constexpr wchar_t kVaultServiceDisplay[] = L"Byteback Recovery Vault & Health Monitor";

SERVICE_STATUS_HANDLE g_svcStatusHandle = nullptr;
SERVICE_STATUS g_svcStatus{};
std::mutex g_svcAppMu;
QCoreApplication* g_svcApp = nullptr;

std::wstring lowerInvariantWin(const std::wstring& s)
{
    if (s.empty()) return {};
    const DWORD flags = LCMAP_LOWERCASE | LCMAP_LINGUISTIC_CASING;
    const int needed = LCMapStringEx(LOCALE_NAME_INVARIANT, flags,
                                     s.data(), static_cast<int>(s.size()),
                                     nullptr, 0, nullptr, nullptr, 0);
    if (needed <= 0) return s;
    std::wstring out(static_cast<size_t>(needed), L'\0');
    const int written = LCMapStringEx(LOCALE_NAME_INVARIANT, flags,
                                      s.data(), static_cast<int>(s.size()),
                                      out.data(), needed, nullptr, nullptr, 0);
    if (written <= 0) return s;
    out.resize(static_cast<size_t>(written));
    return out;
}

std::wstring queryTrustedProgramFilesDir(const wchar_t* regValueName, const wchar_t* envFallbackName)
{
    wchar_t buf[32768]{};
    DWORD cb = sizeof(buf);
    const LONG rc = RegGetValueW(HKEY_LOCAL_MACHINE,
                                 L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion",
                                 regValueName,
                                 RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
                                 nullptr, buf, &cb);
    if (rc == ERROR_SUCCESS && buf[0] != L'\0') {
        std::wstring dir(buf);
        while (dir.size() > 3 && (dir.back() == L'\\' || dir.back() == L'/')) dir.pop_back();
        return dir;
    }
    const DWORD n = GetEnvironmentVariableW(envFallbackName, buf, static_cast<DWORD>(std::size(buf)));
    if (n > 0 && n < std::size(buf)) {
        std::wstring dir(buf, n);
        while (dir.size() > 3 && (dir.back() == L'\\' || dir.back() == L'/')) dir.pop_back();
        return dir;
    }
    return {};
}

bool isTrustedProgramFilesExecutable(const std::wstring& rawExePath,
                                     std::wstring& canonicalOut,
                                     std::string& reasonOut)
{
    if (rawExePath.empty()) {
        reasonOut = "executable path is empty";
        return false;
    }
    wchar_t fullBuf[32768]{};
    const DWORD fullLen = GetFullPathNameW(rawExePath.c_str(), static_cast<DWORD>(std::size(fullBuf)), fullBuf, nullptr);
    if (fullLen == 0 || fullLen >= std::size(fullBuf)) {
        reasonOut = "cannot resolve full executable path";
        return false;
    }
    std::wstring fullPath(fullBuf, fullLen);
    if (fullPath.rfind(L"\\\\?\\", 0) == 0) {
        fullPath.erase(0, 4);
    }
    if (fullPath.size() < 4 ||
        !((fullPath[0] >= L'A' && fullPath[0] <= L'Z') || (fullPath[0] >= L'a' && fullPath[0] <= L'z')) ||
        fullPath[1] != L':' || fullPath[2] != L'\\') {
        reasonOut = "executable must be on a local drive";
        return false;
    }

    const DWORD leafAttrs = GetFileAttributesW(fullPath.c_str());
    if (leafAttrs == INVALID_FILE_ATTRIBUTES) {
        reasonOut = "byteback-vault-agent.exe does not exist";
        return false;
    }
    if ((leafAttrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        reasonOut = "target path is a directory";
        return false;
    }
    if ((leafAttrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
        reasonOut = "executable is a reparse point";
        return false;
    }

    size_t pos = 3;
    while (pos < fullPath.size()) {
        const size_t nextSlash = fullPath.find(L'\\', pos);
        const std::wstring prefix = (nextSlash == std::wstring::npos) ? fullPath : fullPath.substr(0, nextSlash);
        const DWORD attrs = GetFileAttributesW(prefix.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            reasonOut = "path component inaccessible";
            return false;
        }
        if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            reasonOut = "reparse point detected along executable path";
            return false;
        }
        if (nextSlash == std::wstring::npos) break;
        pos = nextSlash + 1;
    }

    HANDLE hFile = CreateFileW(fullPath.c_str(), 0,
                               FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        reasonOut = "cannot open executable to verify final path";
        return false;
    }
    wchar_t finalBuf[32768]{};
    const DWORD finalLen = GetFinalPathNameByHandleW(hFile, finalBuf,
                                                     static_cast<DWORD>(std::size(finalBuf)),
                                                     FILE_NAME_NORMALIZED);
    CloseHandle(hFile);
    if (finalLen == 0 || finalLen >= std::size(finalBuf)) {
        reasonOut = "cannot query final normalized path";
        return false;
    }
    std::wstring finalPath(finalBuf, finalLen);
    if (finalPath.rfind(L"\\\\?\\UNC\\", 0) == 0) {
        reasonOut = "executable cannot reside on a network share";
        return false;
    }
    if (finalPath.rfind(L"\\\\?\\", 0) == 0) {
        finalPath.erase(0, 4);
    }

    const std::wstring fullLower = lowerInvariantWin(fullPath);
    const std::wstring finalLower = lowerInvariantWin(finalPath);
    if (fullLower != finalLower) {
        reasonOut = "executable path redirects through a symlink, junction, or virtual drive";
        return false;
    }

    const std::wstring pf64 = queryTrustedProgramFilesDir(L"ProgramFilesDir", L"ProgramFiles");
    const std::wstring pf86 = queryTrustedProgramFilesDir(L"ProgramFilesDir (x86)", L"ProgramFiles(x86)");
    auto isUnderDir = [&](const std::wstring& rootDir) -> bool {
        if (rootDir.empty()) return false;
        const std::wstring rootLower = lowerInvariantWin(rootDir);
        return fullLower.size() > rootLower.size() + 1 &&
               fullLower.compare(0, rootLower.size(), rootLower) == 0 &&
               fullLower[rootLower.size()] == L'\\';
    };
    if (!isUnderDir(pf64) && !isUnderDir(pf86)) {
        reasonOut = "executable must reside under Program Files or Program Files (x86)";
        return false;
    }

    canonicalOut = finalPath;
    return true;
}

void WINAPI vaultServiceCtrlHandler(DWORD ctrlCode)
{
    if (ctrlCode == SERVICE_CONTROL_STOP || ctrlCode == SERVICE_CONTROL_SHUTDOWN) {
        g_svcStatus.dwCurrentState = SERVICE_STOP_PENDING;
        SetServiceStatus(g_svcStatusHandle, &g_svcStatus);
        std::lock_guard<std::mutex> lk(g_svcAppMu);
        if (g_svcApp) {
            QMetaObject::invokeMethod(g_svcApp, &QCoreApplication::quit, Qt::QueuedConnection);
        }
    }
}

void WINAPI vaultServiceMain(DWORD /*argc*/, LPWSTR* /*argv*/)
{
    g_svcStatusHandle = RegisterServiceCtrlHandlerW(kVaultServiceName, vaultServiceCtrlHandler);
    if (!g_svcStatusHandle) return;

    g_svcStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_svcStatus.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    g_svcStatus.dwCurrentState = SERVICE_RUNNING;
    g_svcStatus.dwWin32ExitCode = NO_ERROR;
    SetServiceStatus(g_svcStatusHandle, &g_svcStatus);

    int fakeArgc = 1;
    char appName[] = "byteback-shell";
    char* fakeArgv[] = { appName, nullptr };
    QCoreApplication svcApp(fakeArgc, fakeArgv);
    QCoreApplication::setOrganizationName(QStringLiteral("Byteback"));
    QCoreApplication::setApplicationName(QStringLiteral("Byteback"));
    QCoreApplication::setApplicationVersion(QStringLiteral(BYTEBACK_APP_VERSION));
    {
        std::lock_guard<std::mutex> lk(g_svcAppMu);
        g_svcApp = &svcApp;
    }

    byteback::shell::HealthVaultService vaultSvc(nullptr, QString(), /*daemonMode=*/true, /*serviceMode=*/true);
    svcApp.exec();
    {
        std::lock_guard<std::mutex> lk(g_svcAppMu);
        g_svcApp = nullptr;
    }

    g_svcStatus.dwCurrentState = SERVICE_STOPPED;
    SetServiceStatus(g_svcStatusHandle, &g_svcStatus);
}

int installWindowsVaultService()
{
    wchar_t exeBuf[32768]{};
    const DWORD exeLen = GetModuleFileNameW(nullptr, exeBuf, static_cast<DWORD>(std::size(exeBuf)));
    if (exeLen == 0 || exeLen >= std::size(exeBuf)) {
        std::fprintf(stderr, "SERVICE_INSTALL_FAIL cannot resolve executable path\n");
        return 1;
    }
    std::wstring agentPath(exeBuf, exeLen);
    const size_t slash = agentPath.find_last_of(L"\\/");
    if (slash == std::wstring::npos) {
        std::fprintf(stderr, "SERVICE_INSTALL_FAIL cannot resolve application directory\n");
        return 1;
    }
    agentPath = agentPath.substr(0, slash + 1) + L"byteback-vault-agent.exe";

    std::wstring trustedAgentExe;
    std::string rejectReason;
    if (!isTrustedProgramFilesExecutable(agentPath, trustedAgentExe, rejectReason)) {
        std::fprintf(stderr, "SERVICE_INSTALL_FAIL %s\n", rejectReason.c_str());
        return 1;
    }

    const std::wstring binCmd = L"\"" + trustedAgentExe + L"\" --vault-service";
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!scm) {
        std::fprintf(stderr, "SERVICE_INSTALL_FAIL OpenSCManager failed (admin rights required, err=%lu)\n",
                     static_cast<unsigned long>(GetLastError()));
        return 1;
    }
    SC_HANDLE svc = CreateServiceW(
        scm, kVaultServiceName, kVaultServiceDisplay,
        SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
        SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
        binCmd.c_str(), nullptr, nullptr, nullptr, nullptr, nullptr);
    if (!svc && GetLastError() == ERROR_SERVICE_EXISTS) {
        svc = OpenServiceW(scm, kVaultServiceName, SERVICE_CHANGE_CONFIG | SERVICE_START);
        if (svc) {
            ChangeServiceConfigW(svc, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START,
                                 SERVICE_ERROR_NORMAL, binCmd.c_str(),
                                 nullptr, nullptr, nullptr, nullptr, nullptr, kVaultServiceDisplay);
        }
    }
    if (!svc) {
        const DWORD err = GetLastError();
        CloseServiceHandle(scm);
        std::fprintf(stderr, "SERVICE_INSTALL_FAIL CreateService failed (err=%lu)\n",
                     static_cast<unsigned long>(err));
        return 1;
    }
    StartServiceW(svc, 0, nullptr);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    std::printf("SERVICE_INSTALLED=%ls\n", kVaultServiceName);
    return 0;
}

int uninstallWindowsVaultService()
{
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        std::fprintf(stderr, "SERVICE_UNINSTALL_FAIL OpenSCManager failed (admin rights required, err=%lu)\n",
                     static_cast<unsigned long>(GetLastError()));
        return 1;
    }
    SC_HANDLE svc = OpenServiceW(scm, kVaultServiceName, SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
    if (!svc) {
        const DWORD err = GetLastError();
        CloseServiceHandle(scm);
        if (err == ERROR_SERVICE_DOES_NOT_EXIST) {
            std::printf("SERVICE_UNINSTALLED=%ls\n", kVaultServiceName);
            return 0;
        }
        std::fprintf(stderr, "SERVICE_UNINSTALL_FAIL OpenService failed (err=%lu)\n",
                     static_cast<unsigned long>(err));
        return 1;
    }
    SERVICE_STATUS st{};
    if (ControlService(svc, SERVICE_CONTROL_STOP, &st)) {
        const ULONGLONG deadline = GetTickCount64() + 5000ULL;
        while (st.dwCurrentState != SERVICE_STOPPED && GetTickCount64() < deadline) {
            Sleep(100);
            if (!QueryServiceStatus(svc, &st)) break;
        }
    }
    const BOOL delOk = DeleteService(svc);
    const DWORD err = GetLastError();
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    if (!delOk && err != ERROR_SERVICE_MARKED_FOR_DELETE) {
        std::fprintf(stderr, "SERVICE_UNINSTALL_FAIL DeleteService failed (err=%lu)\n",
                     static_cast<unsigned long>(err));
        return 1;
    }
    std::printf("SERVICE_UNINSTALLED=%ls\n", kVaultServiceName);
    return 0;
}
#endif

} // namespace

int main(int argc, char* argv[])
{
#ifdef _WIN32
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--install-service") == 0) {
            return installWindowsVaultService();
        }
        if (std::strcmp(argv[i], "--uninstall-service") == 0) {
            return uninstallWindowsVaultService();
        }
        if (std::strcmp(argv[i], "--vault-service") == 0) {
            SERVICE_TABLE_ENTRYW table[] = {
                { const_cast<LPWSTR>(kVaultServiceName), vaultServiceMain },
                { nullptr, nullptr }
            };
            if (!StartServiceCtrlDispatcherW(table)) {
                return 1;
            }
            return 0;
        }
    }
#endif
    // Qt 6.8.3 ships its Fluent implementation as FluentWinUI3; no "Fluent"
    // style module exists in the pinned toolchain.
    QQuickStyle::setStyle("FluentWinUI3");
    QGuiApplication app(argc, argv);
    // Settings (such as expert mode) are stored under this organisation and application.
    QCoreApplication::setOrganizationName(QStringLiteral("Byteback"));
    QCoreApplication::setApplicationName(QStringLiteral("Byteback"));
    QCoreApplication::setApplicationVersion(QStringLiteral(BYTEBACK_APP_VERSION));
    QGuiApplication::setWindowIcon(QIcon(QStringLiteral(":/byteback/icon.ico")));
    byteback::shell::recordDiagnostic(byteback::shell::DiagnosticEvent::Started);

    // Smoke proves facade linkage without loading QML. With no image argument
    // it exercises live drive enumeration; with an image path it exercises the
    // end-to-end scan pipeline. QGuiApplication still initializes the platform,
    // so ctest exercises the same offscreen startup path CI depends on.
    const QStringList arguments = QCoreApplication::arguments();
    const int smokeIndex = arguments.indexOf(QStringLiteral("--smoke"));
    const QByteArray resourceDir = QDir(QCoreApplication::applicationDirPath())
        .filePath(QStringLiteral("resources")).toUtf8();
    const int signatures = bb_set_resource_dir(resourceDir.constData());
    ScanController::setSignaturesLoaded(signatures >= 0);
    if (signatures < 0) {
        byteback::shell::recordDiagnostic(byteback::shell::DiagnosticEvent::SignatureFilesUnavailable);
        std::fprintf(stderr, "Byteback signature files could not be loaded\n");
        if (smokeIndex >= 0) return 1;
    }
    if (smokeIndex >= 0) {
        std::printf("RESOURCE_SIGNATURES=%d\n", signatures);
        if (smokeIndex + 1 < arguments.size()) {
            return runScanSmoke(arguments.at(smokeIndex + 1));
        }
        return runDriveSmoke();
    }

    const int addVaultIdx = arguments.indexOf(QStringLiteral("--add-vault-folder"));
    if (addVaultIdx >= 0) {
        if (addVaultIdx + 1 >= arguments.size()) {
            std::fprintf(stderr, "Usage: byteback-shell --add-vault-folder <directory>\n");
            return 1;
        }
        const QString folder = byteback::shell::HealthVaultService::normalizeCliFolderArgument(
            arguments.at(addVaultIdx + 1));
        byteback::shell::HealthVaultService hv;
        hv.setVaultEnabled(true);
        if (!hv.addVaultFolder(folder)) {
            std::fprintf(stderr, "Failed to add folder to Recovery Vault: %s\n",
                         folder.toUtf8().constData());
            return 1;
        }
        if (!hv.isSnapshotInFlight()) {
            hv.snapshotVaultNow();
        }
        if (hv.isSnapshotInFlight()) {
            QEventLoop waitLoop;
            QTimer waitTimer;
            waitTimer.setSingleShot(true);
            QObject::connect(&waitTimer, &QTimer::timeout, &waitLoop, &QEventLoop::quit);
            QObject::connect(&hv, &byteback::shell::HealthVaultService::snapshotFinished,
                             &waitLoop, &QEventLoop::quit);
            waitTimer.start(15000);
            waitLoop.exec();
        }
        std::printf("VAULT_ADDED=%s\n", folder.toUtf8().constData());
        return 0;
    }

    const QString userTag = QString::fromUtf8(qgetenv("USERNAME").isEmpty() ? qgetenv("USER") : qgetenv("USERNAME"));
    if (arguments.contains(QStringLiteral("--vault-daemon"))) {
        const QString daemonLockName = userTag.isEmpty()
            ? QStringLiteral("byteback-vault-daemon.lock")
            : QStringLiteral("byteback-vault-daemon-%1.lock").arg(userTag);
        QLockFile daemonLock(QDir(QStandardPaths::writableLocation(QStandardPaths::TempLocation))
                                 .filePath(daemonLockName));
        daemonLock.setStaleLockTime(0);
        if (!daemonLock.tryLock(500)) {
            return 0; // daemon already running for this user
        }
        byteback::shell::HealthVaultService daemonVault(nullptr, QString(), true);
        return app.exec();
    }

    const QString lockName = userTag.isEmpty()
        ? QStringLiteral("byteback-shell.lock")
        : QStringLiteral("byteback-shell-%1.lock").arg(userTag);
    QLockFile instanceLock(QDir(QStandardPaths::writableLocation(QStandardPaths::TempLocation))
                               .filePath(lockName));
    instanceLock.setStaleLockTime(0);
    if (!instanceLock.tryLock(1500)) {
        std::fprintf(stderr, "Byteback is already running.\n");
        return 0;
    }

    QQmlApplicationEngine engine;
    byteback::shell::UiSettings uiSettings;
    byteback::shell::HealthVaultService healthVault;
    uiSettings.setInstanceLock(&instanceLock);
    engine.rootContext()->setContextProperty(QStringLiteral("uiSettings"), &uiSettings);
    engine.rootContext()->setContextProperty(QStringLiteral("healthVault"), &healthVault);
    byteback::shell::bindTranslationEngine(&engine);
    installPreviewProvider(engine);
    engine.load(QUrl(QStringLiteral("qrc:/qt/qml/Byteback/qml/Main.qml")));
    if (engine.rootObjects().isEmpty()) {
        return 1;
    }
    return app.exec();
}
