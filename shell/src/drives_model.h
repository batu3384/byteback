#ifndef BYTEBACK_DRIVES_MODEL_H
#define BYTEBACK_DRIVES_MODEL_H

#include <QAbstractListModel>
#include <QHash>
#include <QString>
#include <QVector>
#include <QtQml/qqmlregistration.h>

#include <cstdint>
#include <thread>

class DrivesModel : public QAbstractListModel
{
    Q_OBJECT
    QML_ELEMENT

public:
    enum Roles {
        DriveIdRole = Qt::UserRole + 1,
        LabelRole,
        SizeBytesRole,
        IsRemovableRole,
        IsSystemRole
    };

    explicit DrivesModel(QObject* parent = nullptr);
    ~DrivesModel() override;

    int rowCount(const QModelIndex& parent = QModelIndex()) const override;
    QVariant data(const QModelIndex& index, int role = Qt::DisplayRole) const override;
    QHash<int, QByteArray> roleNames() const override;

private:
    struct DriveRow {
        QString driveId;
        QString label;
        uint64_t sizeBytes = 0;
        bool isRemovable = false;
        bool isSystem = false;
    };

    void setRows(const QVector<DriveRow>& rows);

    QVector<DriveRow> rows_;
    std::thread worker_;
};

#endif // BYTEBACK_DRIVES_MODEL_H
