#include "drives_model.h"

#include <QMap>
#include <QRegularExpression>
#include <QStorageInfo>
#include <QStringList>
#include <QtConcurrent/QtConcurrent>

#include "api/api_common.h"
#include "byteback_api.h"
#include "diagnostics.h"

DrivesModel::DrivesModel(QObject* parent)
    : QAbstractListModel(parent)
{
    connect(&watcher_, &QFutureWatcher<EnumerationResult>::finished, this, [this] {
        applyEnumerationResult(watcher_.result());
    });

    // QtConcurrent + QFutureWatcher is deliberate: the worker captures no model
    // pointer and writes only future-owned state. If the model is destroyed,
    // watcher destruction disconnects delivery; there is no worker-side posting
    // into a dying object.
    refresh();
}

void DrivesModel::refresh()
{
    if (watcher_.isRunning()) {
        return;
    }
    if (enumerationComplete_) {
        enumerationComplete_ = false;
        emit enumerationCompleteChanged();
    }
    if (!errorString_.isEmpty()) {
        errorString_.clear();
        emit errorStringChanged();
    }
    watcher_.setFuture(QtConcurrent::run(&DrivesModel::enumerateDrives));
}

DrivesModel::EnumerationResult DrivesModel::enumerateDrives()
{
    EnumerationResult result;

    try {
        const int count = bb_list_drives([](const bb_drive_info* drive, void* user) {
            auto* out = static_cast<QVector<DriveRow>*>(user);
            out->push_back({
                QString::fromUtf8(drive->id),
                QString::fromUtf8(drive->label),
                drive->size_bytes,
                drive->is_removable != 0,
                drive->is_system != 0,
                drive->is_ssd
            });
        }, &result.rows);

        if (count < 0) {
            const char* lastError = bb_last_error();
            result.error = QString::fromUtf8(lastError && *lastError ? lastError : "drive enumeration failed");
            result.rows.clear();
        } else if (count != static_cast<int>(result.rows.size())) {
            result.error = QStringLiteral("drive enumeration count mismatch");
            result.rows.clear();
        } else {
            // Map mounted Windows drive letters/labels (e.g. "C: (Windows), D:")
            // onto their backing physical drive rows so users can identify disks
            // without guessing from raw hardware model strings alone.
            QMap<int, QStringList> diskVolumes;
            for (const QStorageInfo& vol : QStorageInfo::mountedVolumes()) {
                if (!vol.isValid() || !vol.isReady()) continue;
                const QString root = vol.rootPath();
                if (root.isEmpty()) continue;
                const QByteArray utf8 = root.toUtf8();
                const std::string canonical = byteback::api::canonicalizeExistingDir(
                    std::string(utf8.constData(), static_cast<size_t>(utf8.size())));
                if (canonical.empty()) continue;
                const auto disks = byteback::api::destDiskNumbers(canonical);
                if (!disks.has_value()) continue;
                QString tag = root;
                if (tag.endsWith(QLatin1Char('/')) || tag.endsWith(QLatin1Char('\\'))) {
                    tag.chop(1);
                }
                const QString volName = vol.name().trimmed();
                if (!volName.isEmpty()) {
                    tag = QStringLiteral("%1 (%2)").arg(tag, volName);
                }
                for (int diskNum : *disks) {
                    if (!diskVolumes[diskNum].contains(tag)) {
                        diskVolumes[diskNum].append(tag);
                    }
                }
            }
            static const QRegularExpression kWinPhys(QStringLiteral("PhysicalDrive(\\d+)$"),
                                                     QRegularExpression::CaseInsensitiveOption);
            for (DriveRow& row : result.rows) {
                const QRegularExpressionMatch m = kWinPhys.match(row.driveId);
                if (m.hasMatch()) {
                    const int diskNum = m.captured(1).toInt();
                    const auto it = diskVolumes.constFind(diskNum);
                    if (it != diskVolumes.constEnd() && !it.value().isEmpty()) {
                        row.mountedVolumes = it.value().join(QStringLiteral(", "));
                    }
                }
            }

            // Append discovered iOS local backups, connected Android devices, and iSCSI/SMB sources
            // (avoiding duplicates when an iSCSI LUN is already listed as PhysicalDriveN).
            bb_list_mobile_sources([](const bb_drive_info* src, void* user) {
                auto* rows = static_cast<QVector<DriveRow>*>(user);
                const QString id = QString::fromUtf8(src->id);
                for (const DriveRow& existing : *rows) {
                    if (existing.driveId.compare(id, Qt::CaseInsensitive) == 0) return;
                }
                DriveRow row;
                row.driveId = id;
                row.label = QString::fromUtf8(src->label);
                row.sizeBytes = src->size_bytes;
                row.isRemovable = src->is_removable != 0;
                row.isSystem = false;
                row.isSsd = src->is_ssd;
                if (id.startsWith(QStringLiteral("iosbackup:"), Qt::CaseInsensitive)) {
                    row.mountedVolumes = QStringLiteral("iOS Backup");
                } else if (id.startsWith(QStringLiteral("android-"), Qt::CaseInsensitive)) {
                    row.mountedVolumes = QStringLiteral("Android");
                } else if (id.startsWith(QStringLiteral("\\\\"))) {
                    row.mountedVolumes = QStringLiteral("Network");
                }
                rows->push_back(std::move(row));
            }, &result.rows);
        }
    } catch (...) {
        result.error = QStringLiteral("drive enumeration failed unexpectedly");
        result.rows.clear();
    }

    return result;
}

void DrivesModel::applyEnumerationResult(const EnumerationResult& result)
{
    errorString_ = result.error;
    enumerationComplete_ = true;

    beginResetModel();
    rows_ = result.rows;
    endResetModel();

    int nonSystemCount = 0;
    for (const DriveRow& row : rows_) {
        if (!row.isSystem) {
            ++nonSystemCount;
        }
    }

    if (nonSystemDriveCount_ != nonSystemCount) {
        nonSystemDriveCount_ = nonSystemCount;
        emit nonSystemDriveCountChanged();
    }
    if (!errorString_.isEmpty()) {
        byteback::shell::recordDiagnostic(byteback::shell::DiagnosticEvent::DriveListFailed);
    }
    emit errorStringChanged();
    emit enumerationCompleteChanged();
}

int DrivesModel::rowCount(const QModelIndex& parent) const
{
    return parent.isValid() ? 0 : rows_.size();
}

QVariant DrivesModel::data(const QModelIndex& index, int role) const
{
    if (!index.isValid() || index.row() < 0 || index.row() >= rows_.size()) {
        return {};
    }

    const DriveRow& row = rows_.at(index.row());
    switch (role) {
    case DriveIdRole:
        return row.driveId;
    case LabelRole:
        return row.label;
    case SizeBytesRole:
        return QVariant::fromValue(static_cast<qulonglong>(row.sizeBytes));
    case IsRemovableRole:
        return row.isRemovable;
    case IsSystemRole:
        return row.isSystem;
    case IsSsdRole:
        return row.isSsd;
    case MountedVolumesRole:
        return row.mountedVolumes;
    default:
        return {};
    }
}

QHash<int, QByteArray> DrivesModel::roleNames() const
{
    return {
        {DriveIdRole, "driveId"},
        {LabelRole, "label"},
        {SizeBytesRole, "sizeBytes"},
        {IsRemovableRole, "isRemovable"},
        {IsSystemRole, "isSystem"},
        {IsSsdRole, "isSsd"},
        {MountedVolumesRole, "mountedVolumes"}
    };
}

bool DrivesModel::enumerationComplete() const
{
    return enumerationComplete_;
}

QString DrivesModel::errorString() const
{
    return errorString_;
}

int DrivesModel::nonSystemDriveCount() const
{
    return nonSystemDriveCount_;
}
