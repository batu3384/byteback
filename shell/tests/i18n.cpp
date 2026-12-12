#include <QCoreApplication>
#include <QTranslator>

// Verifies the compiled Turkish catalog: it must load and translate the
// consumer-facing strings the smoke flow depends on, without falling back
// to the English source.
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
        if (got != QString::fromUtf8(check.expected)) return 4;
    }
    return 0;
}
