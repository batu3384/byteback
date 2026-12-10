#include "results_model.h"

ResultsModel::ResultsModel(QObject* parent)
    : QAbstractListModel(parent)
{
}

int ResultsModel::rowCount(const QModelIndex& parent) const
{
    return parent.isValid() ? 0 : rows_.size();
}

QVariant ResultsModel::data(const QModelIndex& index, int role) const
{
    if (!index.isValid() || index.row() < 0 || index.row() >= rows_.size()) {
        return {};
    }

    const Row& row = rows_.at(index.row());
    switch (role) {
    case FileIdRole:
        return QVariant::fromValue(static_cast<qulonglong>(row.fileId));
    case PathRole:
        return row.path;
    case NameRole:
        return row.name;
    case SizeBytesRole:
        return QVariant::fromValue(static_cast<qulonglong>(row.sizeBytes));
    case ConfidenceTierRole:
        return row.confidenceTier;
    case TypeTagRole:
        return QVariant::fromValue(static_cast<quint32>(row.typeTag));
    default:
        return {};
    }
}

QHash<int, QByteArray> ResultsModel::roleNames() const
{
    return {
        {FileIdRole, "fileId"},
        {PathRole, "path"},
        {NameRole, "name"},
        {SizeBytesRole, "sizeBytes"},
        {ConfidenceTierRole, "confidenceTier"},
        {TypeTagRole, "typeTag"}
    };
}

void ResultsModel::appendBatch(const QVector<Row>& batch)
{
    if (batch.isEmpty()) {
        return;
    }

    const int accepted = qMax(0, qMin(batch.size(), kMaxRows - rows_.size()));
    if (accepted > 0) {
        const int first = rows_.size();
        beginInsertRows(QModelIndex(), first, first + accepted - 1);
        for (int i = 0; i < accepted; ++i) {
            rows_.push_back(batch.at(i));
        }
        endInsertRows();
    }

    // totalCount is the facade-streamed generation count, including rows the
    // display cap drops. rows_.size() alone would lie about scan progress.
    totalCount_ += batch.size();
    emit totalCountChanged();

    if (accepted < batch.size() && !truncated_) {
        truncated_ = true;
        emit truncatedChanged();
    }
}

void ResultsModel::clearResults()
{
    beginResetModel();
    rows_.clear();
    endResetModel();
    ++generation_;
    if (totalCount_ != 0) {
        totalCount_ = 0;
        emit totalCountChanged();
    }
    if (truncated_) {
        truncated_ = false;
        emit truncatedChanged();
    }
    emit generationChanged();
}

int ResultsModel::generation() const
{
    return generation_;
}

int ResultsModel::totalCount() const
{
    return totalCount_;
}

bool ResultsModel::truncated() const
{
    return truncated_;
}

int ResultsModel::maxRows() const
{
    return kMaxRows;
}
