#ifndef BYTEBACK_RECOVERY_MODEL_H
#define BYTEBACK_RECOVERY_MODEL_H

#include <QAbstractListModel>
#include <QHash>
#include <QString>
#include <QVector>

// One line per requested file, in request order: the name, a plain outcome,
// and whether the file was recovered.
class RecoveryModel : public QAbstractListModel
{
    Q_OBJECT

public:
    enum Roles {
        NameRole = Qt::UserRole + 1,
        OutcomeRole,
        RecoveredRole
    };

    explicit RecoveryModel(QObject* parent = nullptr);

    int rowCount(const QModelIndex& parent = QModelIndex()) const override;
    QVariant data(const QModelIndex& index, int role = Qt::DisplayRole) const override;
    QHash<int, QByteArray> roleNames() const override;

    void append(const QString& name, const QString& outcome, bool recovered);
    void clear();

private:
    struct Entry {
        QString name;
        QString outcome;
        bool recovered = false;
    };
    QVector<Entry> entries_;
};

#endif // BYTEBACK_RECOVERY_MODEL_H
