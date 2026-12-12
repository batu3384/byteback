#include "language_manager.h"

#include <QCoreApplication>
#include <QDir>
#include <QLocale>
#include <QPointer>
#include <QQmlEngine>
#include <QSettings>
#include <QTranslator>

namespace byteback::shell {

namespace {

QTranslator* gTranslator = nullptr;
QTranslator* gQtTranslator = nullptr;
QPointer<QQmlEngine> gEngine;
QString gLanguage;

void applyLanguage(const QString& normalized, bool persist)
{
    if (!gTranslator) {
        gTranslator = new QTranslator(QCoreApplication::instance());
    }
    if (!gQtTranslator) {
        gQtTranslator = new QTranslator(QCoreApplication::instance());
    }
    QCoreApplication::removeTranslator(gTranslator);
    QCoreApplication::removeTranslator(gQtTranslator);
    if (normalized == QStringLiteral("tr")) {
        const QString qtTrDir = QDir(QCoreApplication::applicationDirPath())
                                    .filePath(QStringLiteral("translations"));
        if (gQtTranslator->load(QStringLiteral("qtbase_tr"), qtTrDir)) {
            QCoreApplication::installTranslator(gQtTranslator);
        }
        if (gTranslator->load(QStringLiteral(":/i18n/byteback_tr.qm"))) {
            QCoreApplication::installTranslator(gTranslator);
        }
    }
    gLanguage = normalized;
    if (persist) {
        QSettings settings(QStringLiteral("Byteback"), QStringLiteral("Byteback"));
        settings.setValue(QStringLiteral("Interface/language"), gLanguage);
    }
    if (gEngine) {
        gEngine->retranslate();
    }
}

void ensureInitialized()
{
    if (!gLanguage.isEmpty()) return;
    QSettings settings(QStringLiteral("Byteback"), QStringLiteral("Byteback"));
    const QString saved = settings.value(QStringLiteral("Interface/language")).toString();
    QString initial;
    if (saved == QStringLiteral("tr") || saved == QStringLiteral("en")) {
        initial = saved;
    } else {
        initial = (QLocale::system().language() == QLocale::Turkish)
                      ? QStringLiteral("tr")
                      : QStringLiteral("en");
    }
    applyLanguage(initial, false);
}

} // namespace

void bindTranslationEngine(QQmlEngine* engine)
{
    gEngine = engine;
    ensureInitialized();
    if (gEngine) {
        gEngine->retranslate();
    }
}

QString currentLanguage()
{
    ensureInitialized();
    return gLanguage;
}

void setCurrentLanguage(const QString& lang)
{
    const QString normalized = (lang.compare(QStringLiteral("tr"), Qt::CaseInsensitive) == 0)
                                   ? QStringLiteral("tr")
                                   : QStringLiteral("en");
    applyLanguage(normalized, true);
}

} // namespace byteback::shell
