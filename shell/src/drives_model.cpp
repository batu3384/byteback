#include "drives_model.h"

#include <QDebug>
#include <QMetaObject>

#include "byteback_api.h"

DrivesModel::DrivesModel(QObject* parent)
    : QAbstractListModel(parent)
{
    // std::thread is sufficient for this one bounded enumeration and avoids a
    // QtConcurrent dependency.
    worker_ = std::thread([this] {
        QVector<DriveRow> rows;
        QString error;

        const int result = bb_list_drives([](const bb_drive_info* drive, void* user) {
            auto* out = static_cast<QVector<DriveRow>*>(user);
            out->push_back({
                QString::fromUtf8(drive->id),
                QString::fromUtf8(drive->label),
                drive->size_bytes,
                drive->is_removable != 0,
                drive->is_system != 0
            });
        }, &rows);

        if (result < 0) {
            const char* lastError = bb_last_error();
            error = QString::fromUtf8(lastError && *lastError ? lastError : "drive enumeration failed");
        }

        // The model is the context object: if it is destroyed before delivery,
        // Qt cancels this queued invocation instead of calling dangling memory.
        QMetaObject::invokeMethod(this, [this, rows, error] {
            if (!error.isEmpty()) {
                qWarning().noquote() << "Drive enumeration failed:" << error;
            }
            setRows(rows);
        }, Qt::QueuedConnection);
    });
}

DrivesModel::~DrivesModel()
{
    if (worker_.joinable()) {
        worker_.join();
    }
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
        {IsSystemRole, "isSystem"}
    };
}

void DrivesModel::setRows(const QVector<DriveRow>& rows)
{
    beginResetModel();
    rows_ = rows;
    endResetModel();
}
