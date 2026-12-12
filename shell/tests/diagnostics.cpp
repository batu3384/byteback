#include "diagnostics.h"

#include <QCoreApplication>
#include <QFile>
#include <QTemporaryDir>

int main(int argc, char** argv)
{
    using namespace byteback::shell;
    QCoreApplication app(argc, argv);
    QCoreApplication::setApplicationVersion(QStringLiteral("1.1.0"));
    QTemporaryDir dir;
    if (!dir.isValid()) return 1;

    recordDiagnostic(DiagnosticEvent::DriveListFailed);
    for (int i = 0; i < 256; ++i) recordDiagnostic(DiagnosticEvent::ScanFailed);
    recordDiagnostic(DiagnosticEvent::RecoveryRejected);
    const auto url = QUrl::fromLocalFile(dir.filePath(QStringLiteral("diagnostics.txt")));
    if (saveDiagnostics(QUrl(QStringLiteral("https://example.test/report"))) ||
        saveDiagnostics(QUrl::fromLocalFile(dir.path())) || !saveDiagnostics(url) ||
        saveDiagnostics(url)) return 2;
    QFile file(url.toLocalFile());
    if (!file.open(QIODevice::ReadOnly)) return 3;
    const auto report = file.readAll();
    if (!report.startsWith("Byteback 1.1.0\n") || report.contains("drive-list-failed") ||
        !report.endsWith("recovery-rejected\n") || report.count('\n') != 129) return 4;
    return 0;
}
