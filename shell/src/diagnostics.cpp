#include "diagnostics.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QFile>
#include <QMutex>
#include <QQueue>

namespace byteback::shell {
namespace {

QMutex mutex;
QQueue<QByteArray> events;
constexpr qsizetype kMaxEvents = 128;

const char* eventName(DiagnosticEvent event)
{
    switch (event) {
    case DiagnosticEvent::Started: return "started";
    case DiagnosticEvent::SignatureFilesUnavailable: return "signature-files-unavailable";
    case DiagnosticEvent::DriveListFailed: return "drive-list-failed";
    case DiagnosticEvent::ScanFailed: return "scan-failed";
    case DiagnosticEvent::RecoveryRejected: return "recovery-rejected";
    case DiagnosticEvent::CsvWriteFailed: return "csv-write-failed";
    case DiagnosticEvent::ReportWriteFailed: return "report-write-failed";
    }
    return "unknown";
}

} // namespace

void recordDiagnostic(DiagnosticEvent event)
{
    const auto time = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs).toLatin1();
    QMutexLocker lock(&mutex);
    if (events.size() == kMaxEvents) events.dequeue();
    events.enqueue(time + ' ' + eventName(event) + '\n');
}

bool saveDiagnostics(const QUrl& destination)
{
    if (!destination.isLocalFile()) return false;
    QByteArray report = "Byteback " + QCoreApplication::applicationVersion().toUtf8() + '\n';
    {
        QMutexLocker lock(&mutex);
        for (const auto& event : events) report += event;
    }
    QFile file(destination.toLocalFile());
    return file.open(QIODevice::WriteOnly | QIODevice::NewOnly) &&
           file.write(report) == report.size() && file.flush();
}

} // namespace byteback::shell
