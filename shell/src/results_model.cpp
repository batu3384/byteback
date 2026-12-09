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
    const int first = rows_.size();
    beginInsertRows(QModelIndex(), first, first + batch.size() - 1);
    rows_.append(batch);
    endInsertRows();
}

void ResultsModel::clearResults()
{
    beginResetModel();
    rows_.clear();
    endResetModel();
    ++generation_;
    emit generationChanged();
}

int ResultsModel::generation() const
{
    return generation_;
}
