#ifndef BYTEBACK_RESULTS_MODEL_H
#define BYTEBACK_RESULTS_MODEL_H

#include <QAbstractListModel>
#include <QHash>
#include <QString>
#include <QVariantMap>
#include <QVector>
#include <QtQml/qqmlregistration.h>

#include <cstdint>
#include <functional>
#include <vector>

#include "byteback_api.h"

class ResultsModel : public QAbstractListModel
{
    Q_OBJECT
    QML_ELEMENT
    Q_PROPERTY(int generation READ generation NOTIFY generationChanged)
    Q_PROPERTY(int totalCount READ totalCount NOTIFY totalCountChanged)
    Q_PROPERTY(bool loadFailed READ loadFailed NOTIFY loadFailedChanged)
    Q_PROPERTY(int pageIndex READ pageIndex NOTIFY pageChanged)
    Q_PROPERTY(bool hasNext READ hasNext NOTIFY pageChanged)
    Q_PROPERTY(bool hasPrev READ hasPrev NOTIFY pageChanged)
    Q_PROPERTY(int pageSize READ pageSize CONSTANT)
    Q_PROPERTY(int selectedCount READ selectedCount NOTIFY selectionChanged)

public:
    // One page of rows is held at a time. The scan database keeps every row;
    // this bounds only the UI copy, so memory does not grow with the scan.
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
        TypeTagRole,
        SelectedRole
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

    void setPageReader(PageReader reader);
    // Streamed batches advance the count only. Rows arrive when a page is read.
    void noteStreamed(int count);
    // Drops the loaded page and the count. The generation is not touched here:
    // it follows the facade through the pages read after this call.
    void clearResults();
    // Navigation loads one page at a time. A failed load keeps the page on screen.
    Q_INVOKABLE void reload();
    Q_INVOKABLE void nextPage();
    Q_INVOKABLE void prevPage();
    // Fields of one loaded row for selection and the preview pane. Empty when
    // the row is out of range.
    Q_INVOKABLE QVariantMap rowAt(int row) const;
    // Selection survives page navigation. Ids die with their generation, so a
    // reset or a clear drops the selection too.
    Q_INVOKABLE void toggleSelected(int row);
    Q_INVOKABLE void setPageSelected(bool selected);
    QVariantList selectedRows() const;
    int selectedCount() const;
    void dropSelection();
    int generation() const;
    int totalCount() const;
    bool loadFailed() const;
    int pageIndex() const;
    bool hasNext() const;
    bool hasPrev() const;
    int pageSize() const;

signals:
    void selectionChanged();
    void generationChanged();
    void totalCountChanged();
    void loadFailedChanged();
    void pageChanged();

private:
    enum class Load { Loaded, Restarted, Failed };
    Load loadPage(uint64_t afterFileId);

    QVector<Row> rows_;
    QHash<uint64_t, QString> selected_; // file id -> name, across pages
    // after_file_id of each page on the current walk; the last one is on screen.
    QVector<uint64_t> cursors_ = {0};
    std::vector<bb_file_entry> buffer_;
    PageReader pageReader_;
    uint32_t generation_ = 0;
    int totalCount_ = 0;
    bool loadFailed_ = false;
    bool hasNext_ = false;
    bool loading_ = false;
};

#endif // BYTEBACK_RESULTS_MODEL_H
