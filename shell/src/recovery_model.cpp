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
    default:
        return {};
    }
}

QHash<int, QByteArray> RecoveryModel::roleNames() const
{
    return {
        {NameRole, "name"},
        {OutcomeRole, "outcome"},
        {RecoveredRole, "recovered"}
    };
}

void RecoveryModel::append(const QString& name, const QString& outcome, bool recovered)
{
    const int row = entries_.size();
    beginInsertRows(QModelIndex(), row, row);
    entries_.append({name, outcome, recovered});
    endInsertRows();
}

void RecoveryModel::clear()
{
    beginResetModel();
    entries_.clear();
    endResetModel();
}
