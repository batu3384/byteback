#ifndef BYTEBACK_RESULTS_MODEL_H
#define BYTEBACK_RESULTS_MODEL_H

#include <QAbstractListModel>
#include <QHash>
#include <QString>
#include <QVector>
#include <QtQml/qqmlregistration.h>

#include <cstdint>

class ResultsModel : public QAbstractListModel
{
    Q_OBJECT
    QML_ELEMENT
    Q_PROPERTY(int generation READ generation NOTIFY generationChanged)
    Q_PROPERTY(int totalCount READ totalCount NOTIFY totalCountChanged)
    Q_PROPERTY(bool truncated READ truncated NOTIFY truncatedChanged)
    Q_PROPERTY(int maxRows READ maxRows CONSTANT)

public:
    // Phase 2 skeleton display bound. The scan database remains the complete
    // result set; this cap bounds only the live UI copy. Phase 3 replaces the
    // skeleton list with a paged/virtualized facade query contract.
    static constexpr int kMaxRows = 10000;

    enum Roles {
        FileIdRole = Qt::UserRole + 1,
        PathRole,
        NameRole,
        SizeBytesRole,
        ConfidenceTierRole,
        TypeTagRole
    };

    struct Row {
        uint64_t fileId = 0;
        QString path;
        QString name;
        uint64_t sizeBytes = 0;
        int confidenceTier = 0;
        uint32_t typeTag = 0;
    };

    explicit ResultsModel(QObject* parent = nullptr);

    int rowCount(const QModelIndex& parent = QModelIndex()) const override;
    QVariant data(const QModelIndex& index, int role = Qt::DisplayRole) const override;
    QHash<int, QByteArray> roleNames() const override;

    void appendBatch(const QVector<Row>& batch);
    // Every clear is a generation boundary: ids visible before it are dead.
    void clearResults();
    int generation() const;
    int totalCount() const;
    bool truncated() const;
    int maxRows() const;

signals:
    void generationChanged();
    void totalCountChanged();
    void truncatedChanged();

private:
    QVector<Row> rows_;
    int generation_ = 0;
    int totalCount_ = 0;
    bool truncated_ = false;
};

#endif // BYTEBACK_RESULTS_MODEL_H
