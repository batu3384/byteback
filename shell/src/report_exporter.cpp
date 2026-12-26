#include "report_exporter.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QStringConverter>
#include <QStringList>
#include <QTextStream>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <string>
#include <vector>

#include "api/api_common.h"
#include "diagnostics.h"
#include "expert_format.h"
#include "recovery/path_util.h"

namespace byteback::shell {

namespace {

bool walkResultsLocked(const SessionReadLease& lease, const std::atomic<bool>& cancelFlag,
                       const std::function<void(const bb_file_entry&)>& row)
{
    if (!lease.valid()) {
        return false;
    }
    constexpr uint32_t kPage = 500;
    constexpr int kAttempts = 3;
    std::vector<bb_file_entry> page(kPage);
    uint64_t cursor = 0;
    uint32_t firstGeneration = 0;
    bool haveGeneration = false;
    int failures = 0;

    for (;;) {
        if (cancelFlag.load(std::memory_order_acquire) || lease.isCancelled()) {
            return false;
        }
        uint32_t count = 0;
        uint32_t generation = 0;
        if (bb_query_files(lease.session(), cursor, kPage, page.data(), &count, &generation) != 0) {
            if (++failures >= kAttempts) {
                return false;
            }
            continue;
        }
        failures = 0;
        // Rows of two generations must never mix in one export.
        if (haveGeneration && generation != firstGeneration) {
            return false;
        }
        firstGeneration = generation;
        haveGeneration = true;
        if (count == 0) {
            return true;
        }
        for (uint32_t i = 0; i < count; ++i) {
            if (cancelFlag.load(std::memory_order_acquire) || lease.isCancelled()) {
                return false;
            }
            row(page[i]);
        }
        cursor = page[count - 1].file_id;
    }
}

QString jsonValueToString(const QJsonValue& value)
{
    if (value.isString()) {
        return value.toString();
    }
    if (value.isBool()) {
        return value.toBool() ? QStringLiteral("true") : QStringLiteral("false");
    }
    if (value.isDouble()) {
        const double d = value.toDouble();
        const double rounded = std::trunc(d);
        if (std::isfinite(d) && d == rounded && std::fabs(d) <= 9007199254740992.0) {
            return QString::number(static_cast<qlonglong>(value.toInteger()));
        }
        return QString::number(d, 'g', 15);
    }
    return QString();
}

} // namespace

QString openUniqueNewFile(const QString& canonicalDir, const QString& stem,
                          const QString& ext, QFile& file)
{
    const QDir dir(canonicalDir);
    QString candidate = dir.filePath(stem + ext);
    file.setFileName(candidate);
    if (file.open(QIODevice::WriteOnly | QIODevice::NewOnly)) {
        return candidate;
    }
    const QString stamp = QDateTime::currentDateTimeUtc().toString(QStringLiteral("yyyyMMdd-HHmmss"));
    for (int n = 1; n <= 999; ++n) {
        candidate = dir.filePath(QStringLiteral("%1-%2-%3%4").arg(stem, stamp).arg(n).arg(ext));
        file.setFileName(candidate);
        if (file.open(QIODevice::WriteOnly | QIODevice::NewOnly)) {
            return candidate;
        }
    }
    return QString();
}

bool walkResults(PreviewGate& gate, const std::atomic<bool>& cancelFlag,
                 const std::function<void(const bb_file_entry&)>& row)
{
    const SessionReadLease lease = gate.acquire();
    return walkResultsLocked(lease, cancelFlag, row);
}

ActivityLogCheck verifyActivityLog(PreviewGate& gate)
{
    ActivityLogCheck out;
    const SessionReadLease lease = gate.acquire();
    if (!lease.valid()) {
        out.isError = true;
        out.message = QCoreApplication::translate(
            "ScanController", "Start a scan first; there is no activity log yet.");
        return out;
    }
    bb_audit_result result{};
    if (bb_audit_verify(lease.session(), &result) != 0) {
        out.isError = true;
        out.message = QString::fromUtf8(bb_last_error());
        return out;
    }
    if (result.ok != 0) {
        out.ok = true;
        out.isError = false;
        out.message = QCoreApplication::translate(
            "ScanController", "Activity log verified: %1 entries, no changes detected.")
            .arg(result.entries);
        return out;
    }
    out.isError = true;
    if (result.broken_at > 0) {
        out.message = QCoreApplication::translate(
            "ScanController", "Activity log check failed at line %1: %2")
            .arg(result.broken_at)
            .arg(QString::fromUtf8(result.detail));
        return out;
    }
    out.message = QCoreApplication::translate(
        "ScanController", "Activity log check failed: %1")
        .arg(QString::fromUtf8(result.detail));
    return out;
}

QString exportResultsCsv(PreviewGate& gate, const QString& canonicalFolder,
                         const std::atomic<bool>& cancelFlag)
{
    if (canonicalFolder.isEmpty() || cancelFlag.load(std::memory_order_acquire)) {
        return QString();
    }
    const SessionReadLease lease = gate.acquire();
    if (!lease.valid()) {
        return QString();
    }
    QFile file;
    const QString path = openUniqueNewFile(canonicalFolder, QStringLiteral("byteback-results"),
                                           QStringLiteral(".csv"), file);
    if (path.isEmpty()) {
        recordDiagnostic(DiagnosticEvent::CsvWriteFailed);
        return QString();
    }
    QTextStream out(&file);
    out.setEncoding(QStringConverter::Utf8);
    out << "fileId,name,path,sizeBytes,confidenceTier\n";
    const bool complete = walkResultsLocked(lease, cancelFlag, [&out](const bb_file_entry& row) {
        out << static_cast<qulonglong>(row.file_id) << ',' << csvField(QString::fromUtf8(row.name)) << ','
            << csvField(QString::fromUtf8(row.path)) << ',' << static_cast<qulonglong>(row.size_bytes)
            << ',' << row.confidence_tier << '\n';
    });
    out.flush();
    const bool writeOk = (file.error() == QFile::NoError);
    file.close();
    if (!complete || !writeOk) {
        QFile::remove(path);
        return QString();
    }
    return path;
}

QString writeForensicHtmlReport(PreviewGate& gate, const QString& sourceLabel,
                                const QString& canonicalFolder,
                                const QString& caseNumber,
                                const QString& investigator,
                                const QString& notes,
                                const std::atomic<bool>& cancelFlag)
{
    if (canonicalFolder.isEmpty() || cancelFlag.load(std::memory_order_acquire)) {
        return QString();
    }
    const SessionReadLease lease = gate.acquire();
    if (!lease.valid()) {
        return QString();
    }
    bb_scan_session* session = lease.session();

    if (!caseNumber.trimmed().isEmpty() || !investigator.trimmed().isEmpty() || !notes.trimmed().isEmpty()) {
        bb_case_info ci{};
        bb_case_info_get(session, &ci); // Preserve existing agency and untouched fields.
        const QByteArray cn = caseNumber.trimmed().toUtf8();
        const QByteArray inv = investigator.trimmed().toUtf8();
        const QByteArray nt = notes.trimmed().toUtf8();
        std::snprintf(ci.case_number, sizeof(ci.case_number), "%s", cn.constData());
        std::snprintf(ci.investigator, sizeof(ci.investigator), "%s", inv.constData());
        std::snprintf(ci.notes, sizeof(ci.notes), "%s", nt.constData());
        bb_case_info_set(session, &ci);
    }

    QFile file;
    const QString path = openUniqueNewFile(canonicalFolder, QStringLiteral("byteback-report"),
                                           QStringLiteral(".html"), file);
    if (path.isEmpty()) {
        recordDiagnostic(DiagnosticEvent::ReportWriteFailed);
        return QString();
    }

    bb_audit_result audit{};
    QString activity = QCoreApplication::translate("ScanController", "not checked");
    if (bb_audit_verify(session, &audit) == 0) {
        activity = audit.ok != 0
            ? QCoreApplication::translate("ScanController", "verified, %1 entries").arg(audit.entries)
            : QCoreApplication::translate("ScanController", "failed: %1").arg(QString::fromUtf8(audit.detail));
    }

    QTextStream out(&file);
    out.setEncoding(QStringConverter::Utf8);
    out << "<!doctype html>\n<meta charset=\"utf-8\">\n<title>Byteback Forensic Report</title>\n"
        << "<style>body{font-family:system-ui,sans-serif;margin:24px;color:#111}table{border-collapse:collapse;width:100%}"
        << "th,td{border:1px solid #d0d7de;padding:6px 8px;text-align:left;font-size:13px}th{background:#f4f6f9}"
        << "code{font-size:11px}</style>\n"
        << "<h1>Byteback Report</h1>\n"
        << "<p><strong>Source:</strong> " << htmlEscape(sourceLabel) << "</p>\n";
    if (!caseNumber.trimmed().isEmpty()) {
        out << "<p><strong>Case number:</strong> " << htmlEscape(caseNumber.trimmed()) << "</p>\n";
    }
    if (!investigator.trimmed().isEmpty()) {
        out << "<p><strong>Investigator:</strong> " << htmlEscape(investigator.trimmed()) << "</p>\n";
    }
    if (!notes.trimmed().isEmpty()) {
        out << "<p><strong>Notes:</strong> " << htmlEscape(notes.trimmed()) << "</p>\n";
    }
    out << "<p><strong>Activity log:</strong> " << htmlEscape(activity) << "</p>\n"
        << "<table>\n<tr><th>Name</th><th>Path</th><th>Size (bytes)</th><th>Confidence</th><th>MD5</th><th>SHA-256</th></tr>\n";

    const bool complete = walkResultsLocked(lease, cancelFlag, [session, &out](const bb_file_entry& row) {
        char md5[64] = {};
        char sha[128] = {};
        bb_recover_file_hashes(session, row.file_id, md5, sizeof(md5), sha, sizeof(sha));
        out << "<tr><td>" << htmlEscape(QString::fromUtf8(row.name)) << "</td><td>"
            << htmlEscape(QString::fromUtf8(row.path)) << "</td><td>" << static_cast<qulonglong>(row.size_bytes)
            << "</td><td>" << row.confidence_tier << "</td><td><code>"
            << htmlEscape(QString::fromLatin1(md5)) << "</code></td><td><code>"
            << htmlEscape(QString::fromLatin1(sha)) << "</code></td></tr>\n";
    });
    out << "</table>\n";
    out.flush();
    const bool writeOk = (file.error() == QFile::NoError);
    file.close();
    if (!complete || !writeOk) {
        QFile::remove(path);
        return QString();
    }
    return path;
}

bool exportJsonTableToCsv(const QString& json, const QString& kind,
                          const QString& destFilePath, QString& errorOut)
{
    errorOut.clear();
    const QString trimmedKind = kind.trimmed().toLower();
    if (trimmedKind != QStringLiteral("mobile") &&
        trimmedKind != QStringLiteral("duplicates") &&
        trimmedKind != QStringLiteral("space")) {
        errorOut = QCoreApplication::translate("ScanController", "Unsupported CSV export table type.");
        return false;
    }
    if (destFilePath.trimmed().isEmpty()) {
        errorOut = QCoreApplication::translate("ScanController", "Choose a destination file path.");
        return false;
    }

    QJsonParseError parseError{};
    const QJsonDocument doc = QJsonDocument::fromJson(json.toUtf8(), &parseError);
    if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
        errorOut = QCoreApplication::translate("ScanController", "Could not parse table data for CSV export.");
        return false;
    }

    const QFileInfo fi(destFilePath);
    if (fi.isSymLink()) {
        errorOut = QCoreApplication::translate("ScanController", "Refusing to write through a symbolic link.");
        return false;
    }
    const std::string baseUtf8 = fi.fileName().toUtf8().toStdString();
    if (baseUtf8.empty() || byteback::safeBasename(baseUtf8) != baseUtf8) {
        errorOut = QCoreApplication::translate("ScanController", "Invalid destination file name.");
        return false;
    }
    const std::string canonicalParent =
        byteback::api::canonicalizeExistingDir(fi.absolutePath().toUtf8().toStdString());
    if (canonicalParent.empty() || byteback::api::destPolicyViolation(canonicalParent)) {
        errorOut = QCoreApplication::translate(
            "ScanController", "Destination folder does not exist or is not allowed.");
        return false;
    }

    const QString safePath = QDir(QString::fromUtf8(
        canonicalParent.data(), static_cast<qsizetype>(canonicalParent.size()))).filePath(fi.fileName());
    QFile file(safePath);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        errorOut = QCoreApplication::translate("ScanController", "Could not open destination file for writing.");
        return false;
    }

    const QJsonObject root = doc.object();
    QTextStream out(&file);
    out.setEncoding(QStringConverter::Utf8);

    if (trimmedKind == QStringLiteral("mobile")) {
        out << "status,source,contact,text,timestamp\n";
        const QString defaultSource = root.value(QStringLiteral("kind")).toString();

        const QJsonArray live = root.value(QStringLiteral("live")).toArray();
        for (const QJsonValue& item : live) {
            const QJsonObject obj = item.toObject();
            QString source = obj.value(QStringLiteral("source")).toString();
            if (source.isEmpty()) source = obj.value(QStringLiteral("type")).toString();
            if (source.isEmpty()) source = defaultSource;

            QString contact = obj.value(QStringLiteral("contact")).toString();
            if (contact.isEmpty()) contact = obj.value(QStringLiteral("address")).toString();
            if (contact.isEmpty()) {
                const QString fullName = (obj.value(QStringLiteral("first")).toString() + QLatin1Char(' ') +
                                          obj.value(QStringLiteral("last")).toString()).trimmed();
                contact = fullName;
            }

            QString text = obj.value(QStringLiteral("text")).toString();
            if (text.isEmpty()) text = obj.value(QStringLiteral("value")).toString();
            if (text.isEmpty() && obj.value(QStringLiteral("type")).toString() == QStringLiteral("call")) {
                text = QStringLiteral("duration=%1s answered=%2")
                    .arg(jsonValueToString(obj.value(QStringLiteral("duration"))))
                    .arg(obj.value(QStringLiteral("answered")).toBool() ? QStringLiteral("true") : QStringLiteral("false"));
            }

            const QString ts = jsonValueToString(obj.value(QStringLiteral("timestamp")));
            out << csvField(QStringLiteral("live")) << ','
                << csvField(source) << ','
                << csvField(contact) << ','
                << csvField(text) << ','
                << csvField(ts) << '\n';
        }

        const QJsonArray deleted = root.value(QStringLiteral("deleted")).toArray();
        for (const QJsonValue& item : deleted) {
            const QJsonObject obj = item.toObject();
            QString source = obj.value(QStringLiteral("source")).toString();
            if (source.isEmpty()) source = QStringLiteral("deleted");
            const QString contact = obj.value(QStringLiteral("contact")).toString();

            QString text = obj.value(QStringLiteral("text")).toString();
            if (text.isEmpty() && obj.value(QStringLiteral("fields")).isArray()) {
                QStringList parts;
                const QJsonArray fields = obj.value(QStringLiteral("fields")).toArray();
                parts.reserve(fields.size());
                for (const QJsonValue& fv : fields) {
                    parts.append(fv.isString() ? fv.toString() : jsonValueToString(fv));
                }
                text = parts.join(QStringLiteral(" | "));
            }
            const QString ts = jsonValueToString(obj.value(QStringLiteral("timestamp")));
            out << csvField(QStringLiteral("deleted")) << ','
                << csvField(source) << ','
                << csvField(contact) << ','
                << csvField(text) << ','
                << csvField(ts) << '\n';
        }
    } else if (trimmedKind == QStringLiteral("duplicates")) {
        out << "group,hash,size,path\n";
        const QJsonArray groups = root.value(QStringLiteral("groups")).toArray();
        for (qsizetype g = 0; g < groups.size(); ++g) {
            const QJsonObject grp = groups.at(g).toObject();
            QString hash = grp.value(QStringLiteral("sha256")).toString();
            if (hash.isEmpty()) hash = grp.value(QStringLiteral("hash")).toString();
            const qulonglong size = static_cast<qulonglong>(
                std::max<qint64>(0, grp.value(QStringLiteral("size")).toInteger()));
            QJsonArray files = grp.value(QStringLiteral("files")).toArray();
            if (files.isEmpty()) files = grp.value(QStringLiteral("paths")).toArray();
            for (const QJsonValue& f : files) {
                out << (g + 1) << ','
                    << csvField(hash) << ','
                    << size << ','
                    << csvField(f.toString()) << '\n';
            }
        }
    } else if (trimmedKind == QStringLiteral("space")) {
        out << "path,bytes,files,percent\n";
        QJsonArray folders = root.value(QStringLiteral("folders")).toArray();
        qulonglong totalBytes = static_cast<qulonglong>(
            std::max<qint64>(0, root.value(QStringLiteral("totalBytes")).toInteger()));
        if (!folders.isEmpty()) {
            if (totalBytes == 0) {
                for (const QJsonValue& v : folders) {
                    totalBytes += static_cast<qulonglong>(
                        std::max<qint64>(0, v.toObject().value(QStringLiteral("bytes")).toInteger()));
                }
            }
            for (const QJsonValue& v : folders) {
                const QJsonObject f = v.toObject();
                QString path = f.value(QStringLiteral("path")).toString();
                if (path.isEmpty()) path = f.value(QStringLiteral("name")).toString();
                const qulonglong bytes = static_cast<qulonglong>(
                    std::max<qint64>(0, f.value(QStringLiteral("bytes")).toInteger()));
                const qulonglong files = static_cast<qulonglong>(
                    std::max<qint64>(0, f.value(QStringLiteral("files")).toInteger()));
                const double pct = f.contains(QStringLiteral("percent"))
                    ? f.value(QStringLiteral("percent")).toDouble()
                    : (totalBytes > 0 ? (static_cast<double>(bytes) * 100.0 / static_cast<double>(totalBytes)) : 0.0);
                out << csvField(path) << ','
                    << bytes << ','
                    << files << ','
                    << QString::number(pct, 'f', 2) << '\n';
            }
        } else {
            const QJsonArray byExt = root.value(QStringLiteral("byExtension")).toArray();
            if (totalBytes == 0) {
                for (const QJsonValue& v : byExt) {
                    totalBytes += static_cast<qulonglong>(
                        std::max<qint64>(0, v.toObject().value(QStringLiteral("bytes")).toInteger()));
                }
            }
            for (const QJsonValue& v : byExt) {
                const QJsonObject e = v.toObject();
                const QString ext = e.value(QStringLiteral("ext")).toString();
                const qulonglong bytes = static_cast<qulonglong>(
                    std::max<qint64>(0, e.value(QStringLiteral("bytes")).toInteger()));
                const double pct = totalBytes > 0
                    ? (static_cast<double>(bytes) * 100.0 / static_cast<double>(totalBytes))
                    : 0.0;
                out << csvField(ext) << ','
                    << bytes << ','
                    << 0 << ','
                    << QString::number(pct, 'f', 2) << '\n';
            }
        }
    }

    out.flush();
    const bool ok = (file.error() == QFile::NoError);
    file.close();
    if (!ok) {
        errorOut = QCoreApplication::translate("ScanController", "Failed while writing the CSV file.");
        return false;
    }
    return true;
}

} // namespace byteback::shell
