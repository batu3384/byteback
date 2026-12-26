#ifndef BYTEBACK_REPORT_EXPORTER_H
#define BYTEBACK_REPORT_EXPORTER_H

#include <QFile>
#include <QString>

#include <atomic>
#include <functional>

#include "byteback_api.h"
#include "preview_gate.h"

namespace byteback::shell {

struct ActivityLogCheck {
    bool ok = false;
    bool isError = false;
    QString message;
};

// Opens a new output file in a canonical directory without following
// pre-existing files or symlinks (QIODevice::NewOnly), falling back to a
// UTC timestamped suffix on name collision.
QString openUniqueNewFile(const QString& canonicalDir, const QString& stem,
                          const QString& ext, QFile& file);

// Walks every result of one generation in ascending file_id order under a
// SessionReadLease. Checks cancelFlag and lease.isCancelled() on every batch
// and row so teardown or cancellation aborts within milliseconds.
bool walkResults(PreviewGate& gate, const std::atomic<bool>& cancelFlag,
                 const std::function<void(const bb_file_entry&)>& row);

// Verifies the tamper-evident activity log of the active session under a
// SessionReadLease.
ActivityLogCheck verifyActivityLog(PreviewGate& gate);

// Exports all scan results in the active session to a unique CSV file inside
// canonicalFolder. Returns the written file path, or empty string on error/cancel.
QString exportResultsCsv(PreviewGate& gate, const QString& canonicalFolder,
                         const std::atomic<bool>& cancelFlag);

// Writes a self-contained HTML forensic report (with case metadata, activity
// log verification status, and per-file MD5/SHA-256 digests) into canonicalFolder.
// Returns the written file path, or empty string on error/cancel.
QString writeForensicHtmlReport(PreviewGate& gate, const QString& sourceLabel,
                                const QString& canonicalFolder,
                                const QString& caseNumber,
                                const QString& investigator,
                                const QString& notes,
                                const std::atomic<bool>& cancelFlag);

// Exports structured expert-tool JSON tables ("mobile", "duplicates", "space")
// to destFilePath using RFC 4180 CSV escaping and spreadsheet formula-injection
// neutralization (=, +, -, @, tab, CR).
bool exportJsonTableToCsv(const QString& json, const QString& kind,
                          const QString& destFilePath, QString& errorOut);

} // namespace byteback::shell

#endif // BYTEBACK_REPORT_EXPORTER_H
