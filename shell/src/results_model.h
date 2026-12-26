#ifndef BYTEBACK_RESULTS_MODEL_H
#define BYTEBACK_RESULTS_MODEL_H

#include <QAbstractListModel>
#include <QHash>
#include <QSet>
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
    Q_PROPERTY(int pageIndex READ pageIndex NOTIFY pagingChanged)
    Q_PROPERTY(bool hasNext READ hasNext NOTIFY pagingChanged)
    Q_PROPERTY(bool hasPrev READ hasPrev NOTIFY pagingChanged)
    Q_PROPERTY(int pageSize READ pageSize CONSTANT)
    Q_PROPERTY(int selectedCount READ selectedCount NOTIFY selectionChanged)
    Q_PROPERTY(qulonglong selectedTotalBytes READ selectedTotalBytes NOTIFY selectionChanged)
    Q_PROPERTY(int filteredCount READ filteredCount NOTIFY filterChanged)
    Q_PROPERTY(QString searchQuery READ searchQuery WRITE setSearchQuery NOTIFY filterChanged)
    Q_PROPERTY(QString categoryFilter READ categoryFilter WRITE setCategoryFilter NOTIFY filterChanged)
    Q_PROPERTY(int statusFilter READ statusFilter WRITE setStatusFilter NOTIFY filterChanged)
    Q_PROPERTY(QString sortOrder READ sortOrder WRITE setSortOrder NOTIFY filterChanged)
    Q_PROPERTY(qulonglong sizeMin READ sizeMin WRITE setSizeMin NOTIFY filterChanged)
    Q_PROPERTY(qulonglong sizeMax READ sizeMax WRITE setSizeMax NOTIFY filterChanged)
    Q_PROPERTY(qint64 dateFrom READ dateFrom WRITE setDateFrom NOTIFY filterChanged)
    Q_PROPERTY(qint64 dateTo READ dateTo WRITE setDateTo NOTIFY filterChanged)
    Q_PROPERTY(bool includeDuplicates READ includeDuplicates WRITE setIncludeDuplicates NOTIFY filterChanged)
    Q_PROPERTY(QString folderPrefix READ folderPrefix WRITE setFolderPrefix NOTIFY filterChanged)
    Q_PROPERTY(QString extensionFilter READ extensionFilter WRITE setExtensionFilter NOTIFY filterChanged)
    Q_PROPERTY(QVariantList folders READ folders NOTIFY foldersChanged)
    Q_PROPERTY(QVariantList folderTreeNodes READ folderTreeNodes NOTIFY foldersChanged)
    Q_PROPERTY(QVariantMap categoryCounts READ categoryCounts NOTIFY categoryCountsChanged)
    Q_PROPERTY(bool liveRefreshBusy READ liveRefreshBusy NOTIFY liveRefreshBusyChanged)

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
        SelectedRole,
        CategoryRole,
        ExtensionRole,
        StatusRole,
        ReconstructedRole,
        ConfidenceRole,
        ModifiedAtRole
    };

    struct Row {
        uint64_t fileId = 0;
        QString path;
        QString name;
        uint64_t sizeBytes = 0;
        int confidenceTier = 0;
        uint32_t typeTag = 0;
        QString category;
        QString extension;
        int status = 0;
        bool reconstructed = false;
        int confidence = 0;
        qint64 modifiedAt = 0;
    };

    // Same contract as bb_query_files. The controller binds it to the live
    // session and unbinds it before the session is destroyed.
    using PageReader = std::function<int(uint64_t afterFileId, uint32_t limit,
                                         bb_file_entry* out, uint32_t* count,
                                         uint32_t* generation)>;
    using ExPageReader = std::function<int(const bb_file_filter* filter, uint32_t offset,
                                           uint32_t limit, bb_file_entry_ex* out,
                                           uint32_t* count, uint32_t* generation)>;
    using CountReader = std::function<int(const bb_file_filter* filter, uint64_t* total,
                                          uint32_t* generation)>;
    using CategoryReader = std::function<int(bb_category_counts* out, uint32_t* generation)>;
    using IdReader = std::function<int(const bb_file_filter* filter, uint64_t* out,
                                       uint32_t maxCount, uint32_t* count, uint32_t* generation)>;
    using FolderReader = std::function<int(bb_folder_entry* out, uint32_t maxCount,
                                           uint32_t* count, uint32_t* generation)>;
    // Sums size_bytes for the given ids of the current generation.
    using BytesReader = std::function<int(const uint64_t* ids, uint32_t count,
                                          uint64_t* totalOut, uint32_t* generation)>;

    explicit ResultsModel(QObject* parent = nullptr);

    int rowCount(const QModelIndex& parent = QModelIndex()) const override;
    QVariant data(const QModelIndex& index, int role = Qt::DisplayRole) const override;
    QHash<int, QByteArray> roleNames() const override;

    void setPageReader(PageReader reader);
    void setBytesReader(BytesReader reader);
    void setExtendedReaders(ExPageReader exReader, CountReader countReader,
                            CategoryReader categoryReader, IdReader idReader,
                            FolderReader folderReader = nullptr);
    // Streamed batches advance the count only. Rows arrive when a page is read.
    void noteStreamed(int count);
    // Drops the loaded page and the count. The generation is not touched here:
    // it follows the facade through the pages read after this call.
    void clearResults(bool clearFilters = false);
    // Navigation loads one page at a time. A failed load keeps the page on screen.
    Q_INVOKABLE void reload();
    Q_INVOKABLE void refreshLive();
    Q_INVOKABLE void nextPage();
    Q_INVOKABLE void prevPage();
    // Fields of one loaded row for selection and the preview pane. Empty when
    // the row is out of range.
    Q_INVOKABLE QVariantMap rowAt(int row) const;
    // Selection survives page navigation. Ids die with their generation, so a
    // reset or a clear drops the selection too.
    Q_INVOKABLE void toggleSelected(int row);
    Q_INVOKABLE void selectRange(int fromRow, int toRow);
    Q_INVOKABLE void selectFileId(qulonglong fileId, const QString& name);
    Q_INVOKABLE int indexOfFileId(qulonglong fileId) const;
    Q_INVOKABLE void setPageSelected(bool selected);
    Q_INVOKABLE void selectAllMatching();
    Q_INVOKABLE void selectFolder(const QString& folderPrefix, bool selected);
    Q_INVOKABLE void toggleFolderExpanded(const QString& folderPath);
    Q_INVOKABLE void setAllFoldersExpanded(bool expanded);
    Q_INVOKABLE int folderCheckState(const QString& folderPath) const;
    Q_INVOKABLE void clearSelection();
    Q_INVOKABLE void resetFilters();
    QVariantList selectedRows() const;
    QVector<qulonglong> selectedIds() const;
    int selectedCount() const;
    qulonglong selectedTotalBytes() const;
    void dropSelection();
    int generation() const;
    int totalCount() const;
    int filteredCount() const;
    QString searchQuery() const;
    void setSearchQuery(const QString& q);
    QString extensionFilter() const;
    void setExtensionFilter(const QString& e);
    QString categoryFilter() const;
    void setCategoryFilter(const QString& c);
    int statusFilter() const;
    void setStatusFilter(int s);
    QString sortOrder() const;
    void setSortOrder(const QString& o);
    qulonglong sizeMin() const;
    void setSizeMin(qulonglong v);
    qulonglong sizeMax() const;
    void setSizeMax(qulonglong v);
    qint64 dateFrom() const;
    void setDateFrom(qint64 v);
    qint64 dateTo() const;
    void setDateTo(qint64 v);
    bool includeDuplicates() const;
    void setIncludeDuplicates(bool v);
    QString folderPrefix() const;
    void setFolderPrefix(const QString& p);
    QVariantList folders() const;
    QVariantList folderTreeNodes() const;
    QVariantMap categoryCounts() const;
    bool liveRefreshBusy() const;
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
    void pagingChanged();
    void filterChanged();
    void categoryCountsChanged();
    void foldersChanged();
    void liveRefreshBusyChanged();

private:
    enum class Load { Loaded, Restarted, Failed };
    struct ActiveFilterStorage {
        QByteArray category;
        QByteArray query;
        QByteArray orderBy;
        QByteArray folderPrefix;
        QByteArray extensions;
        bb_file_filter filter{};
    };
    struct FolderNode {
        QString path;
        QString lowerPath;
        QString name;
        int parentIndex = -1;
        int depth = 0;
        uint64_t directCount = 0;
        uint64_t totalCount = 0;
        uint64_t directBytes = 0;
        uint64_t totalBytes = 0;
        bool isVirtualRoot = false;
        int checkState = 0; // 0 = unchecked, 1 = partial, 2 = checked
        QVector<int> children;
    };

    void populateFilter(ActiveFilterStorage& af, const QString* folderPrefixOverride = nullptr) const;
    Load loadPage(uint64_t afterFileId);
    Load loadExtendedPage(int targetPage);
    void refreshCategoryCounts();
    void refreshFolders();
    void rebuildFolderTree(const std::vector<bb_folder_entry>& entries, uint32_t count);
    void rebuildVisibleFolderTree();
    bool updateFolderCheckStates(bool emitIfChanged);
    void trackSelectedFolder(uint64_t fileId, const QString& normalizedFolder);
    void untrackSelectedFolder(uint64_t fileId);
    void clearTrackedFolders();
    void applyFilterChange();

    QVector<Row> rows_;
    BytesReader bytesReader_;
    mutable qulonglong selectedBytesCache_ = 0;
    mutable bool selectedBytesCacheValid_ = false;
    QHash<uint64_t, QString> selected_; // file id -> name, across pages
    QHash<uint64_t, QString> selectedFolderById_; // file id -> lowercase normalized parent folder
    QHash<QString, int> selectedCountByFolder_;   // lowercase normalized folder -> selected count
    // after_file_id of each page on the current walk; the last one is on screen.
    QVector<uint64_t> cursors_ = {0};
    int exPageIndex_ = 0;
    std::vector<bb_file_entry> buffer_;
    std::vector<bb_file_entry_ex> exBuffer_;
    PageReader pageReader_;
    ExPageReader exPageReader_;
    CountReader countReader_;
    CategoryReader categoryReader_;
    IdReader idReader_;
    FolderReader folderReader_;
    QString searchQuery_;
    QString categoryFilter_;
    QString extensionFilter_;
    int statusFilter_ = BB_STATUS_ALL;
    QString sortOrder_;
    uint64_t sizeMin_ = 0;
    uint64_t sizeMax_ = 0;
    qint64 dateFrom_ = 0;
    qint64 dateTo_ = 0;
    bool includeDuplicates_ = false;
    QString folderPrefix_;
    QVariantList folders_;
    QVector<FolderNode> folderNodes_;
    QVector<int> rootFolderIndices_;
    QHash<QString, int> folderIndexByLower_;
    QSet<QString> expandedFolders_;
    QVariantList folderTreeNodes_;
    bool folderTreeExpansionInitialized_ = false;
    int filteredCount_ = 0;
    QVariantMap categoryCounts_;
    uint32_t generation_ = 0;
    int totalCount_ = 0;
    bool loadFailed_ = false;
    bool hasNext_ = false;
    bool loading_ = false;
    bool liveRefreshBusy_ = false;
    bool metaLoaded_ = false;
    uint32_t metaGeneration_ = 0;
    int lastMetaTotalCount_ = -1;
    int lastMetaFilteredCount_ = -1;
    bool filterDirtySinceLive_ = false;
    bool lastExtendedLoadChanged_ = false;
};

#endif // BYTEBACK_RESULTS_MODEL_H
