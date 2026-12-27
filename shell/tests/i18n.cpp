#include <QCoreApplication>
#include <QFile>
#include <QStringList>
#include <QTranslator>

#include <cstdio>

// Verifies the compiled Turkish catalog AND the source .ts catalog:
// 1. Loads the compiled .qm and checks consumer-facing smoke translations.
// 2. When the .ts source path is passed as argv[2], asserts:
//    - 0 entries with type="unfinished"
//    - 0 UTF-8 / Windows-1254 mojibake sequences or U+FFFD replacement characters.
int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    if (argc < 2) return 1;

    QTranslator translator;
    if (!translator.load(QString::fromLocal8Bit(argv[1]))) return 2;
    if (!QCoreApplication::installTranslator(&translator)) return 3;

    struct {
        const char* context;
        const char* source;
        const char* expected;
    } checks[] = {
        {"ScanTypePage", "Quick search", "Hızlı tarama"},
        {"ScanTypePage", "Deep search", "Derin tarama"},
        {"RecoveryPage", "Back to files", "Dosyalara dön"},
        {"ResultsPage", "Deleted", "Silinmiş"},
        {"ScanController", "Recovered", "Kurtarıldı"},
    };
    for (const auto& check : checks) {
        const QString got = QCoreApplication::translate(check.context, check.source);
        if (got != QString::fromUtf8(check.expected)) {
            std::fprintf(stderr, "i18n mismatch [%s]: got '%s', expected '%s'\n",
                         check.context, got.toUtf8().constData(), check.expected);
            return 4;
        }
    }

    if (argc >= 3) {
        QFile tsFile(QString::fromLocal8Bit(argv[2]));
        if (!tsFile.open(QIODevice::ReadOnly)) {
            std::fprintf(stderr, "i18n failed to open .ts file: %s\n", argv[2]);
            return 5;
        }
        const QByteArray raw = tsFile.readAll();
        const QString text = QString::fromUtf8(raw);

        if (text.contains(QStringLiteral("type=\"unfinished\""))) {
            std::fprintf(stderr, "i18n failed: byteback_tr.ts contains unfinished translations\n");
            return 6;
        }

        if (text.contains(QChar(0xFFFD))) {
            std::fprintf(stderr, "i18n failed: byteback_tr.ts contains U+FFFD replacement character\n");
            return 7;
        }

        // Common double-encoded UTF-8 mojibake signatures for Turkish & punctuation.
        const QStringList mojibakePatterns = {
            QString::fromUtf8("\xC3\x83\xC2\xA7"), // Ã§ (ç)
            QString::fromUtf8("\xC3\x83\xC2\xB6"), // Ã¶ (ö)
            QString::fromUtf8("\xC3\x83\xC2\xBC"), // Ã¼ (ü)
            QString::fromUtf8("\xC3\x83\xC2\x87"), // Ã‡ (Ç)
            QString::fromUtf8("\xC3\x83\xC2\x96"), // Ã– (Ö)
            QString::fromUtf8("\xC3\x83\xC2\x9C"), // Ãœ (Ü)
            QString::fromUtf8("\xC3\x84\xC2\xB1"), // Ä± (ı)
            QString::fromUtf8("\xC3\x84\xC2\xB0"), // Ä° (İ)
            QString::fromUtf8("\xC3\x84\xC2\x9F"), // ÄŸ (ğ)
            QString::fromUtf8("\xC3\x84\xC2\x9E"), // Äž (Ğ)
            QString::fromUtf8("\xC3\x85\xC2\x9F"), // ÅŸ (ş)
            QString::fromUtf8("\xC3\x85\xC2\x9E"), // Åž (Ş)
            QString::fromUtf8("\xC3\xA2\xE2\x82\xAC"), // â€ (em-dash / ellipsis / quotes)
            QString::fromUtf8("\xC3\x82\xC2\xB7"), // Â· (middle dot)
            QString::fromUtf8("\xC3\x82\xC2\xB0"), // Â° (degree)
        };
        for (const QString& bad : mojibakePatterns) {
            const qsizetype pos = text.indexOf(bad);
            if (pos >= 0) {
                const int lineNo = static_cast<int>(text.left(pos).count(QLatin1Char('\n'))) + 1;
                std::fprintf(stderr, "i18n failed: mojibake pattern '%s' at line %d\n",
                             bad.toUtf8().constData(), lineNo);
                return 8;
            }
        }
    }

    return 0;
}
