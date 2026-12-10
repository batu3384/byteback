#ifndef BYTEBACK_RESULTS_MODEL_H
#define BYTEBACK_RESULTS_MODEL_H

#include <QAbstractListModel>
#include <QHash>
#include <QString>
#include <QVector>
#include <QtQml/qqmlregistration.h>

#include <cstdint>
#include <functional>

#include "byteback_api.h"

class ResultsModel : public QAbstractListModel
{
    Q_OBJECT
    QML_ELEMENT
    Q_PROPERTY(int generation READ generation NOTIFY generationChanged)
    Q_PROPERTY(int totalCount READ totalCount NOTIFY totalCountChanged)
    Q_PROPERTY(bool loadFailed READ loadFailed NOTIFY loadFailedChanged)

public:
    // Rows are read one page at a time, on request. This bounds the UI copy,
    // not the result set: the scan database keeps every row.
    static constexpr uint32_t kPageSize = 500;
    // A failed read can be generation churn during a RESET. Retry it a
    // bounded number of times, then surface the failure.
    static constexpr int kMaxAttempts = 3;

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

    // Same contract as bb_query_files. The controller binds it to the live
    // session and unbinds it before the session is destroyed.
    using PageReader = std::function<int(uint64_t afterFileId, uint32_t limit,
                                         bb_file_entry* out, uint32_t* count,
                                         uint32_t* generation)>;

    explicit ResultsModel(QObject* parent = nullptr);

    int rowCount(const QModelIndex& parent = QModelIndex()) const override;
    QVariant data(const QModelIndex& index, int role = Qt::DisplayRole) const override;
    QHash<int, QByteArray> roleNames() const override;

    bool canFetchMore(const QModelIndex& parent) const override;
    void fetchMore(const QModelIndex& parent) override;

    void setPageReader(PageReader reader);
    // Streamed batches advance the count only. Rows arrive when a page is read.
    void noteStreamed(int count);
    // Drops loaded rows and the count. The generation is not touched here: it
    // follows the facade, through the pages read after this call.
    void clearResults();
    // ListView never calls canFetchMore or fetchMore, so QML requests pages here.
    Q_INVOKABLE void loadNextPage();
    int generation() const;
    int totalCount() const;
    bool loadFailed() const;

signals:
    void generationChanged();
    void totalCountChanged();
    void loadFailedChanged();

private:
    QVector<Row> rows_;
    PageReader pageReader_;
    uint32_t generation_ = 0;
    int totalCount_ = 0;
    bool loadFailed_ = false;
};

#endif // BYTEBACK_RESULTS_MODEL_H
