#ifndef BYTEBACK_DRIVES_MODEL_H
#define BYTEBACK_DRIVES_MODEL_H

#include <QAbstractListModel>
#include <QFutureWatcher>
#include <QHash>
#include <QString>
#include <QVector>
#include <QtQml/qqmlregistration.h>

#include <cstdint>

class DrivesModel : public QAbstractListModel
{
    Q_OBJECT
    QML_ELEMENT
    Q_PROPERTY(bool enumerationComplete READ enumerationComplete NOTIFY enumerationCompleteChanged)
    Q_PROPERTY(QString errorString READ errorString NOTIFY errorStringChanged)
    Q_PROPERTY(int nonSystemDriveCount READ nonSystemDriveCount NOTIFY nonSystemDriveCountChanged)
    Q_PROPERTY(int count READ count NOTIFY enumerationCompleteChanged)

public:
    enum Roles {
        DriveIdRole = Qt::UserRole + 1,
        LabelRole,
        SizeBytesRole,
        IsRemovableRole,
        IsSystemRole,
        IsSsdRole,
        MountedVolumesRole
    };

    explicit DrivesModel(QObject* parent = nullptr);

    int rowCount(const QModelIndex& parent = QModelIndex()) const override;
    QVariant data(const QModelIndex& index, int role = Qt::DisplayRole) const override;
    QHash<int, QByteArray> roleNames() const override;

    bool enumerationComplete() const;
    QString errorString() const;
    int nonSystemDriveCount() const;
    int count() const { return static_cast<int>(rows_.size()); }

    Q_INVOKABLE void refresh();

signals:
    void enumerationCompleteChanged();
    void errorStringChanged();
    void nonSystemDriveCountChanged();

private:
    struct DriveRow {
        QString driveId;
        QString label;
        uint64_t sizeBytes = 0;
        bool isRemovable = false;
        bool isSystem = false;
        int isSsd = -1;
        QString mountedVolumes;
    };

    struct EnumerationResult {
        QVector<DriveRow> rows;
        QString error;
    };

    static EnumerationResult enumerateDrives();
    void applyEnumerationResult(const EnumerationResult& result);

    QVector<DriveRow> rows_;
    QString errorString_;
    QFutureWatcher<EnumerationResult> watcher_;
    int nonSystemDriveCount_ = 0;
    bool enumerationComplete_ = false;
};

#endif // BYTEBACK_DRIVES_MODEL_H
