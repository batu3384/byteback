#include "recovery_model.h"

RecoveryModel::RecoveryModel(QObject* parent)
    : QAbstractListModel(parent)
{
}

int RecoveryModel::rowCount(const QModelIndex& parent) const
{
    return parent.isValid() ? 0 : entries_.size();
}

QVariant RecoveryModel::data(const QModelIndex& index, int role) const
{
    if (!index.isValid() || index.row() < 0 || index.row() >= entries_.size()) {
        return {};
    }
    const Entry& entry = entries_.at(index.row());
    switch (role) {
    case NameRole:
        return entry.name;
    case OutcomeRole:
        return entry.outcome;
    case RecoveredRole:
        return entry.recovered;
    case OutcomeKindRole:
        return entry.outcomeKind;
    default:
        return {};
    }
}

QHash<int, QByteArray> RecoveryModel::roleNames() const
{
    return {
        {NameRole, "name"},
        {OutcomeRole, "outcome"},
        {RecoveredRole, "recovered"},
        {OutcomeKindRole, "outcomeKind"}
    };
}

void RecoveryModel::append(const QString& name, const QString& outcome, bool recovered, int outcomeKind)
{
    const int kind = outcomeKind >= 0 ? outcomeKind : (recovered ? Recovered : Failed);
    const int row = entries_.size();
    beginInsertRows(QModelIndex(), row, row);
    entries_.append({name, outcome, recovered, kind});
    endInsertRows();
}

void RecoveryModel::appendBatch(const QVector<Entry>& batch)
{
    if (batch.isEmpty()) {
        return;
    }
    const int first = entries_.size();
    const int last = first + batch.size() - 1;
    beginInsertRows(QModelIndex(), first, last);
    entries_.reserve(entries_.size() + batch.size());
    for (const Entry& e : batch) {
        entries_.append(e);
    }
    endInsertRows();
}

void RecoveryModel::clear()
{
    beginResetModel();
    entries_.clear();
    endResetModel();
}
