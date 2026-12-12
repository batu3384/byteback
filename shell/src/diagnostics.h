#pragma once

#include <QUrl>

namespace byteback::shell {

enum class DiagnosticEvent {
    Started, SignatureFilesUnavailable, DriveListFailed, ScanFailed,
    RecoveryRejected, CsvWriteFailed, ReportWriteFailed
};

void recordDiagnostic(DiagnosticEvent event);
bool saveDiagnostics(const QUrl& destination);

} // namespace byteback::shell
