#include "drives_model.h"

#include <QtConcurrent/QtConcurrent>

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
        {IsSsdRole, "isSsd"}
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
