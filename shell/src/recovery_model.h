#ifndef BYTEBACK_RECOVERY_MODEL_H
#define BYTEBACK_RECOVERY_MODEL_H

#include <QAbstractListModel>
#include <QHash>
#include <QString>
#include <QVector>

// One line per requested file, in request order: the name, a plain outcome,
// and its status kind (0 = failed, 1 = recovered, 2 = skipped).
class RecoveryModel : public QAbstractListModel
{
    Q_OBJECT

public:
    enum OutcomeKind {
        Failed = 0,
        Recovered = 1,
        Skipped = 2
    };
    Q_ENUM(OutcomeKind)

    enum Roles {
        NameRole = Qt::UserRole + 1,
        OutcomeRole,
        RecoveredRole,
        OutcomeKindRole
    };

    struct Entry {
        QString name;
        QString outcome;
        bool recovered = false;
        int outcomeKind = Failed;
    };

    explicit RecoveryModel(QObject* parent = nullptr);

    int rowCount(const QModelIndex& parent = QModelIndex()) const override;
    QVariant data(const QModelIndex& index, int role = Qt::DisplayRole) const override;
    QHash<int, QByteArray> roleNames() const override;

    void append(const QString& name, const QString& outcome, bool recovered, int outcomeKind = -1);
    void appendBatch(const QVector<Entry>& batch);
    void clear();

private:
    QVector<Entry> entries_;
};

#endif // BYTEBACK_RECOVERY_MODEL_H
