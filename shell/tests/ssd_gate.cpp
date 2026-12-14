#include <QGuiApplication>
#include <QMetaObject>
#include <QQmlComponent>
#include <QQmlEngine>
#include <QQmlContext>
#include <QVariantMap>

#include <cstdio>
#include <memory>

namespace {

int failures = 0;

void check(bool ok, const char* name)
{
    if (!ok) {
        std::fprintf(stderr, "SSD_GATE_FAIL %s\n", name);
        ++failures;
    }
}

bool flag(QObject* object, const char* property)
{
    return object != nullptr && object->property(property).toBool();
}

// Loads ScanTypePage for one drive class. The page only reads its scan object
// when a search starts, and this gate never starts one.
std::unique_ptr<QObject> loadPage(QQmlEngine& engine, QObject& scan, int isSsd)
{
    QQmlComponent component(&engine, QUrl::fromLocalFile(QStringLiteral(BYTEBACK_QML_DIR "/ScanTypePage.qml")));
    const QVariantMap props{
        {QStringLiteral("scan"), QVariant::fromValue(&scan)},
        {QStringLiteral("driveId"), QStringLiteral("probe")},
        {QStringLiteral("driveLabel"), QStringLiteral("probe")},
        {QStringLiteral("isSsd"), isSsd},
        {QStringLiteral("encryption"), 0},
    };
    std::unique_ptr<QObject> page(component.createWithInitialProperties(props, engine.rootContext()));
    if (!page) {
        std::fprintf(stderr, "SSD_GATE_FAIL page did not instantiate: %s\n",
                     qPrintable(component.errorString()));
        ++failures;
    }
    return page;
}

void hddStartsImmediately(QQmlEngine& engine, QObject& scan)
{
    auto page = loadPage(engine, scan, 0);
    if (!page) return;
    check(flag(page->findChild<QObject*>(QStringLiteral("quickStart")), "enabled"),
          "hdd quick search is enabled without a notice");
    check(flag(page->findChild<QObject*>(QStringLiteral("deepStart")), "enabled"),
          "hdd deep search is enabled without a notice");
    check(!flag(page->findChild<QObject*>(QStringLiteral("ssdNotice")), "visible"),
          "hdd shows no ssd notice");
}

// An SSD and an undetermined drive (-1) share one rule: no search starts
// until the notice is acknowledged.
void undeterminedDriveNeedsAcknowledgement(QQmlEngine& engine, QObject& scan, int isSsd, const char* label)
{
    auto page = loadPage(engine, scan, isSsd);
    if (!page) return;
    QObject* quick = page->findChild<QObject*>(QStringLiteral("quickStart"));
    QObject* deep = page->findChild<QObject*>(QStringLiteral("deepStart"));
    QObject* ack = page->findChild<QObject*>(QStringLiteral("ssdAck"));
    check(flag(page->findChild<QObject*>(QStringLiteral("ssdNotice")), "visible"),
          label);
    check(!flag(quick, "enabled"), label);
    check(!flag(deep, "enabled"), label);
    check(flag(ack, "visible"), label);

    const bool clicked = ack != nullptr && QMetaObject::invokeMethod(ack, "click");
    check(clicked, label);
    check(flag(quick, "enabled") && flag(deep, "enabled"), label);
    check(!flag(ack, "visible"), label);
}

void veraCryptManualToggleGatesStart(QQmlEngine& engine, QObject& scan)
{
    auto page = loadPage(engine, scan, 0);
    if (!page) return;
    QObject* toggle = page->findChild<QObject*>(QStringLiteral("veraCryptToggle"));
    QObject* secret = page->findChild<QObject*>(QStringLiteral("secretField"));
    QObject* quick = page->findChild<QObject*>(QStringLiteral("quickStart"));
    QObject* deep = page->findChild<QObject*>(QStringLiteral("deepStart"));
    check(toggle != nullptr && secret != nullptr, "veracrypt toggle and secretField exist");
    if (!toggle || !secret) return;

    check(flag(quick, "enabled") && flag(deep, "enabled"), "plain hdd starts before veracrypt toggle");
    toggle->setProperty("checked", true);
    QMetaObject::invokeMethod(toggle, "toggled");
    check(!flag(quick, "enabled") && !flag(deep, "enabled"), "veracrypt toggle gates start until password entered");

    secret->setProperty("text", QStringLiteral("my-vc-pass"));
    check(flag(quick, "enabled") && flag(deep, "enabled"), "veracrypt password re-enables start");
}

} // namespace

int main(int argc, char* argv[])
{
    QGuiApplication app(argc, argv);
    QQmlEngine engine;
    QObject scan;
    hddStartsImmediately(engine, scan);
    undeterminedDriveNeedsAcknowledgement(engine, scan, 1, "ssd gate: ssd");
    undeterminedDriveNeedsAcknowledgement(engine, scan, -1, "ssd gate: unknown");
    veraCryptManualToggleGatesStart(engine, scan);
    if (failures != 0) {
        return 1;
    }
    std::printf("SSD_GATE_OK\n");
    return 0;
}
