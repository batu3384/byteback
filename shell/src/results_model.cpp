#include "results_model.h"

#include <algorithm>
#include <cstring>
#include <utility>

namespace {

ResultsModel::Row rowFromEntry(const bb_file_entry& entry)
{
    ResultsModel::Row row;
    row.fileId = entry.file_id;
    row.path = QString::fromUtf8(entry.path);
    row.name = QString::fromUtf8(entry.name);
    row.sizeBytes = entry.size_bytes;
    row.confidenceTier = entry.confidence_tier;
    row.typeTag = entry.type_tag;
    return row;
}

ResultsModel::Row rowFromEntryEx(const bb_file_entry_ex& entry)
{
    ResultsModel::Row row = rowFromEntry(entry.base);
    row.category = QString::fromUtf8(entry.category);
    row.extension = QString::fromUtf8(entry.extension);
    row.status = entry.status;
    row.reconstructed = std::strncmp(entry.source, "carver", 6) == 0;
    row.confidence = entry.confidence;
    row.modifiedAt = entry.modified_at > 0 ? entry.modified_at : entry.created_at;
    return row;
}

} // namespace

ResultsModel::ResultsModel(QObject* parent)
    : QAbstractListModel(parent)
    , buffer_(kPageSize + 1)
    , exBuffer_(kPageSize + 1)
{
}

int ResultsModel::rowCount(const QModelIndex& parent) const
{
    return parent.isValid() ? 0 : rows_.size();
}

QVariant ResultsModel::data(const QModelIndex& index, int role) const
{
    if (!index.isValid() || index.row() < 0 || index.row() >= rows_.size()) {
        return {};
    }

    const Row& row = rows_.at(index.row());
    switch (role) {
    case FileIdRole:
        return QVariant::fromValue(static_cast<qulonglong>(row.fileId));
    case PathRole:
        return row.path;
    case NameRole:
        return row.name;
    case SizeBytesRole:
        return QVariant::fromValue(static_cast<qulonglong>(row.sizeBytes));
    case ConfidenceTierRole:
        return row.confidenceTier;
    case TypeTagRole:
        return QVariant::fromValue(static_cast<quint32>(row.typeTag));
    case SelectedRole:
        return selected_.contains(row.fileId);
    case CategoryRole:
        return row.category;
    case ExtensionRole:
        return row.extension;
    case StatusRole:
        return row.status;
    case ReconstructedRole:
        return row.reconstructed;
    case ConfidenceRole:
        return row.confidence;
    case ModifiedAtRole:
        return QVariant::fromValue(row.modifiedAt);
    default:
        return {};
    }
}

QHash<int, QByteArray> ResultsModel::roleNames() const
{
    return {
        {FileIdRole, "fileId"},
        {PathRole, "path"},
        {NameRole, "name"},
        {SizeBytesRole, "sizeBytes"},
        {ConfidenceTierRole, "confidenceTier"},
        {TypeTagRole, "typeTag"},
        {SelectedRole, "selected"},
        {CategoryRole, "category"},
        {ExtensionRole, "extension"},
        {StatusRole, "status"},
        {ReconstructedRole, "reconstructed"},
        {ConfidenceRole, "confidence"},
        {ModifiedAtRole, "modifiedAt"}
    };
}

void ResultsModel::toggleSelected(int row)
{
    if (row < 0 || row >= rows_.size()) {
        return;
    }
    const Row& r = rows_.at(row);
    if (selected_.contains(r.fileId)) {
        selected_.remove(r.fileId);
    } else {
        selected_.insert(r.fileId, r.name);
    }
    emit dataChanged(index(row, 0), index(row, 0), {SelectedRole});
    selectedBytesCacheValid_ = false;
    emit selectionChanged();
}

void ResultsModel::selectRange(int fromRow, int toRow)
{
    if (rows_.isEmpty()) {
        return;
    }
    const int lo = std::clamp(std::min(fromRow, toRow), 0, static_cast<int>(rows_.size()) - 1);
    const int hi = std::clamp(std::max(fromRow, toRow), 0, static_cast<int>(rows_.size()) - 1);
    for (int i = lo; i <= hi; ++i) {
        const Row& r = rows_.at(i);
        selected_.insert(r.fileId, r.name);
    }
    emit dataChanged(index(lo, 0), index(hi, 0), {SelectedRole});
    selectedBytesCacheValid_ = false;
    emit selectionChanged();
}

void ResultsModel::setPageSelected(bool selected)
{
    for (const Row& r : rows_) {
        if (selected) {
            selected_.insert(r.fileId, r.name);
        } else {
            selected_.remove(r.fileId);
        }
    }
    if (!rows_.isEmpty()) {
        emit dataChanged(index(0, 0), index(rows_.size() - 1, 0), {SelectedRole});
    }
    selectedBytesCacheValid_ = false;
    emit selectionChanged();
}

QVariantList ResultsModel::selectedRows() const
{
    QVariantList out;
    for (auto it = selected_.constBegin(); it != selected_.constEnd(); ++it) {
        out.append(QVariantMap{{QStringLiteral("fileId"), QVariant::fromValue(static_cast<qulonglong>(it.key()))},
                               {QStringLiteral("name"), it.value()}});
    }
    return out;
}

int ResultsModel::selectedCount() const
{
    return static_cast<int>(selected_.size());
}

void ResultsModel::dropSelection()
{
    if (!selected_.isEmpty()) {
        selected_.clear();
        selectedBytesCacheValid_ = false;
        emit selectionChanged();
    }
}

void ResultsModel::setPageReader(PageReader reader)
{
    pageReader_ = std::move(reader);
}

void ResultsModel::setExtendedReaders(ExPageReader exReader, CountReader countReader,
                                      CategoryReader categoryReader, IdReader idReader,
                                      FolderReader folderReader)
{
    exPageReader_ = std::move(exReader);
    countReader_ = std::move(countReader);
    categoryReader_ = std::move(categoryReader);
    idReader_ = std::move(idReader);
    folderReader_ = std::move(folderReader);
}

void ResultsModel::noteStreamed(int count)
{
    totalCount_ += count;
    emit totalCountChanged();
}

void ResultsModel::clearResults(bool clearFilters)
{
    beginResetModel();
    rows_.clear();
    endResetModel();
    dropSelection();
    cursors_ = {0};
    exPageIndex_ = 0;
    hasNext_ = false;
    filteredCount_ = 0;
    categoryCounts_.clear();
    folders_.clear();
    folderPrefix_.clear();
    extensionFilter_.clear();
    if (clearFilters) {
        searchQuery_.clear();
        categoryFilter_.clear();
        statusFilter_ = BB_STATUS_ALL;
        sortOrder_.clear();
        sizeMin_ = 0;
        sizeMax_ = 0;
        dateFrom_ = 0;
        dateTo_ = 0;
        includeDuplicates_ = false;
    }
    if (totalCount_ != 0) {
        totalCount_ = 0;
        emit totalCountChanged();
    }
    if (loadFailed_) {
        loadFailed_ = false;
        emit loadFailedChanged();
    }
    emit filterChanged();
    emit categoryCountsChanged();
    emit foldersChanged();
    emit pagingChanged();
    emit pageChanged();
}

void ResultsModel::reload()
{
    if (exPageReader_) {
        loadExtendedPage(exPageIndex_);
        refreshCategoryCounts();
        refreshFolders();
    } else {
        loadPage(cursors_.last());
    }
    emit pagingChanged();
    emit pageChanged();
}

void ResultsModel::refreshLive()
{
    if (exPageReader_) {
        loadExtendedPage(exPageIndex_);
        refreshCategoryCounts();
        refreshFolders();
    } else if (pageReader_) {
        loadPage(cursors_.last());
    }
    emit pagingChanged();
}

void ResultsModel::nextPage()
{
    if (!hasNext_ || rows_.isEmpty()) {
        return;
    }
    if (exPageReader_) {
        if (loadExtendedPage(exPageIndex_ + 1) == Load::Loaded) {
            ++exPageIndex_;
        }
        emit pagingChanged();
        emit pageChanged();
        return;
    }
    const uint64_t cursor = rows_.last().fileId;
    if (loadPage(cursor) == Load::Loaded) {
        cursors_.push_back(cursor);
    }
    emit pagingChanged();
    emit pageChanged();
}

void ResultsModel::prevPage()
{
    if (exPageReader_) {
        if (exPageIndex_ <= 0) {
            return;
        }
        if (loadExtendedPage(exPageIndex_ - 1) == Load::Loaded) {
            --exPageIndex_;
        }
        emit pagingChanged();
        emit pageChanged();
        return;
    }
    if (cursors_.size() < 2) {
        return;
    }
    if (loadPage(cursors_[cursors_.size() - 2]) == Load::Loaded) {
        cursors_.pop_back();
    }
    emit pagingChanged();
    emit pageChanged();
}

// Reads the page after afterFileId into rows_. Rows and paging state are set
// before the model reset is announced, so a slot that re-enters navigation
// sees a consistent page; re-entry is refused while a load is in progress.
ResultsModel::Load ResultsModel::loadPage(uint64_t afterFileId)
{
    if (!pageReader_ || loading_) {
        return Load::Failed;
    }
    struct Busy {
        bool& flag;
        explicit Busy(bool& f) : flag(f) { flag = true; }
        ~Busy() { flag = false; }
    } busy{loading_};

    bool restarted = false;
    for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
        uint32_t count = 0;
        uint32_t generation = 0;
        // One extra row tells whether a next page exists without a second read.
        if (pageReader_(afterFileId, kPageSize + 1, buffer_.data(), &count, &generation) != 0 ||
            count > kPageSize + 1) {
            continue;
        }

        if (generation != generation_) {
            // Ids of another generation are invalid here. Drop the page and
            // walk again from the first one.
            beginResetModel();
            rows_.clear();
            endResetModel();
            dropSelection();
            generation_ = generation;
            emit generationChanged();
            cursors_ = {0};
            afterFileId = 0;
            restarted = true;
            continue;
        }

        const uint32_t shown = std::min(count, kPageSize);
        beginResetModel();
        rows_.clear();
        for (uint32_t i = 0; i < shown; ++i) {
            rows_.push_back(rowFromEntry(buffer_[i]));
        }
        hasNext_ = count > kPageSize;
        endResetModel();
        if (loadFailed_) {
            loadFailed_ = false;
            emit loadFailedChanged();
        }
        return restarted ? Load::Restarted : Load::Loaded;
    }

    loadFailed_ = true;
    emit loadFailedChanged();
    return Load::Failed;
}

QVariantMap ResultsModel::rowAt(int row) const
{
    if (row < 0 || row >= rows_.size()) {
        return {};
    }
    const Row& r = rows_.at(row);
    return {
        {QStringLiteral("fileId"), QVariant::fromValue(static_cast<qulonglong>(r.fileId))},
        {QStringLiteral("name"), r.name},
        {QStringLiteral("path"), r.path},
        {QStringLiteral("sizeBytes"), QVariant::fromValue(static_cast<qulonglong>(r.sizeBytes))},
        {QStringLiteral("confidenceTier"), r.confidenceTier},
        {QStringLiteral("category"), r.category},
        {QStringLiteral("extension"), r.extension},
        {QStringLiteral("status"), r.status},
        {QStringLiteral("reconstructed"), r.reconstructed},
        {QStringLiteral("confidence"), r.confidence},
        {QStringLiteral("modifiedAt"), QVariant::fromValue(r.modifiedAt)},
    };
}

void ResultsModel::selectFileId(qulonglong fileId, const QString& name)
{
    if (fileId == 0) {
        return;
    }
    const QString label = name.isEmpty() ? (tr("File #") + QString::number(fileId)) : name;
    selected_.insert(fileId, label);
    for (int i = 0; i < rows_.size(); ++i) {
        if (rows_.at(i).fileId == fileId) {
            emit dataChanged(index(i, 0), index(i, 0), {SelectedRole});
            break;
        }
    }
    selectedBytesCacheValid_ = false;
    emit selectionChanged();
}

int ResultsModel::indexOfFileId(qulonglong fileId) const
{
    for (int i = 0; i < rows_.size(); ++i) {
        if (rows_.at(i).fileId == fileId) {
            return i;
        }
    }
    return -1;
}

void ResultsModel::selectAllMatching()
{
    if (!idReader_) {
        setPageSelected(true);
        return;
    }
    const QByteArray catUtf8 = categoryFilter_.toUtf8();
    const QByteArray queryUtf8 = searchQuery_.trimmed().toUtf8();
    const QByteArray orderUtf8 = sortOrder_.toUtf8();
    const QByteArray folderUtf8 = folderPrefix_.trimmed().toUtf8();
    const QByteArray extUtf8 = extensionFilter_.trimmed().toUtf8();
    bb_file_filter filter{};
    filter.status = statusFilter_;
    filter.include_duplicates = includeDuplicates_ ? 1 : 0;
    filter.category = catUtf8.isEmpty() ? nullptr : catUtf8.constData();
    filter.query = queryUtf8.isEmpty() ? nullptr : queryUtf8.constData();
    filter.order_by = orderUtf8.isEmpty() ? nullptr : orderUtf8.constData();
    filter.size_min = sizeMin_;
    filter.size_max = sizeMax_;
    filter.date_from = dateFrom_;
    filter.date_to = dateTo_;
    filter.folder_prefix = folderUtf8.isEmpty() ? nullptr : folderUtf8.constData();
    filter.extensions = extUtf8.isEmpty() ? nullptr : extUtf8.constData();

    // When the matching set is moderate (<= 5000), fetch real filenames via
    // exPageReader_ so RecoveryPage never shows synthetic "File #N" names.
    if (exPageReader_ && filteredCount_ > 0 && filteredCount_ <= 5000) {
        constexpr uint32_t kBatch = 500;
        std::vector<bb_file_entry_ex> batch(kBatch);
        uint32_t offset = 0;
        while (offset < static_cast<uint32_t>(filteredCount_)) {
            uint32_t count = 0;
            uint32_t gen = 0;
            if (exPageReader_(&filter, offset, kBatch, batch.data(), &count, &gen) != 0) {
                break;
            }
            if (gen != generation_) {
                reload();
                return;
            }
            if (count == 0) break;
            for (uint32_t i = 0; i < count; ++i) {
                const uint64_t fid = batch[i].base.file_id;
                selected_.insert(fid, QString::fromUtf8(batch[i].base.name));
            }
            offset += count;
            if (count < kBatch) break;
        }
        if (!rows_.isEmpty()) {
            emit dataChanged(index(0, 0), index(rows_.size() - 1, 0), {SelectedRole});
        }
        selectedBytesCacheValid_ = false;
        emit selectionChanged();
        return;
    }

    constexpr uint32_t kMaxSelect = 100000;
    std::vector<uint64_t> ids(kMaxSelect);
    uint32_t count = 0;
    uint32_t generation = 0;
    if (idReader_(&filter, ids.data(), kMaxSelect, &count, &generation) != 0) {
        return;
    }
    if (generation != generation_) {
        reload();
        return;
    }
    for (uint32_t i = 0; i < count; ++i) {
        if (!selected_.contains(ids[i])) {
            selected_.insert(ids[i], tr("File #") + QString::number(ids[i]));
        }
    }
    for (const Row& r : rows_) {
        if (selected_.contains(r.fileId)) {
            selected_.insert(r.fileId, r.name);
        }
    }
    if (!rows_.isEmpty()) {
        emit dataChanged(index(0, 0), index(rows_.size() - 1, 0), {SelectedRole});
    }
    selectedBytesCacheValid_ = false;
    emit selectionChanged();
}

void ResultsModel::setBytesReader(BytesReader reader)
{
    bytesReader_ = std::move(reader);
}

qulonglong ResultsModel::selectedTotalBytes() const
{
    if (selectedBytesCacheValid_) {
        return selectedBytesCache_;
    }
    selectedBytesCacheValid_ = true;
    selectedBytesCache_ = 0;
    if (!bytesReader_ || selected_.isEmpty()) {
        return selectedBytesCache_;
    }
    std::vector<uint64_t> ids;
    ids.reserve(selected_.size());
    for (auto it = selected_.constBegin(); it != selected_.constEnd(); ++it) {
        ids.push_back(it.key());
    }
    constexpr size_t kChunk = 5000;
    uint64_t grandTotal = 0;
    for (size_t off = 0; off < ids.size(); off += kChunk) {
        const uint32_t take = static_cast<uint32_t>(std::min<size_t>(kChunk, ids.size() - off));
        uint64_t partTotal = 0;
        uint32_t generation = 0;
        if (bytesReader_(ids.data() + off, take, &partTotal, &generation) != 0 ||
            generation != generation_) {
            return selectedBytesCache_;
        }
        grandTotal += partTotal;
    }
    selectedBytesCache_ = grandTotal;
    return selectedBytesCache_;
}

void ResultsModel::selectFolder(const QString& folderPrefix, bool selected)
{
    if (!idReader_ || folderPrefix.isEmpty()) {
        return;
    }
    bb_file_filter filter{};
    const QByteArray folderUtf8 = folderPrefix.toUtf8();
    filter.status = BB_STATUS_ALL;
    filter.include_duplicates = includeDuplicates_ ? 1 : 0;
    filter.folder_prefix = folderUtf8.constData();

    constexpr uint32_t kMaxSelect = 100000;
    std::vector<uint64_t> ids(kMaxSelect);
    uint32_t count = 0;
    uint32_t generation = 0;
    if (idReader_(&filter, ids.data(), kMaxSelect, &count, &generation) != 0) {
        return;
    }
    if (generation != generation_) {
        reload();
        return;
    }
    if (count == 0) {
        return;
    }
    if (selected) {
        for (uint32_t i = 0; i < count; ++i) {
            if (!selected_.contains(ids[i])) {
                selected_.insert(ids[i], tr("File #") + QString::number(ids[i]));
            }
        }
        // Replace synthetic names with real ones wherever rows are loaded.
        for (const Row& r : rows_) {
            if (selected_.contains(r.fileId)) {
                selected_.insert(r.fileId, r.name);
            }
        }
    } else {
        for (uint32_t i = 0; i < count; ++i) {
            selected_.remove(ids[i]);
        }
    }
    if (!rows_.isEmpty()) {
        emit dataChanged(index(0, 0), index(rows_.size() - 1, 0), {SelectedRole});
    }
    selectedBytesCacheValid_ = false;
    emit selectionChanged();
}

QVector<qulonglong> ResultsModel::selectedIds() const
{
    QVector<qulonglong> out;
    out.reserve(selected_.size());
    for (auto it = selected_.constBegin(); it != selected_.constEnd(); ++it) {
        out.append(it.key());
    }
    return out;
}

void ResultsModel::clearSelection()
{
    if (selected_.isEmpty()) {
        return;
    }
    selected_.clear();
    if (!rows_.isEmpty()) {
        emit dataChanged(index(0, 0), index(rows_.size() - 1, 0), {SelectedRole});
    }
    selectedBytesCacheValid_ = false;
    emit selectionChanged();
}

void ResultsModel::resetFilters()
{
    searchQuery_.clear();
    categoryFilter_.clear();
    statusFilter_ = BB_STATUS_ALL;
    sortOrder_.clear();
    sizeMin_ = 0;
    sizeMax_ = 0;
    dateFrom_ = 0;
    dateTo_ = 0;
    includeDuplicates_ = false;
    folderPrefix_.clear();
    extensionFilter_.clear();
    applyFilterChange();
}

void ResultsModel::applyFilterChange()
{
    exPageIndex_ = 0;
    cursors_ = {0};
    if (exPageReader_) {
        loadExtendedPage(0);
    }
    emit filterChanged();
    emit pagingChanged();
    emit pageChanged();
}

ResultsModel::Load ResultsModel::loadExtendedPage(int targetPage)
{
    if (!exPageReader_ || loading_) {
        return Load::Failed;
    }
    struct Busy {
        bool& flag;
        explicit Busy(bool& f) : flag(f) { flag = true; }
        ~Busy() { flag = false; }
    } busy{loading_};

    const QByteArray catUtf8 = categoryFilter_.toUtf8();
    const QByteArray queryUtf8 = searchQuery_.trimmed().toUtf8();
    const QByteArray orderUtf8 = sortOrder_.toUtf8();
    const QByteArray folderUtf8 = folderPrefix_.trimmed().toUtf8();
    const QByteArray extUtf8 = extensionFilter_.trimmed().toUtf8();
    bb_file_filter filter{};
    filter.status = statusFilter_;
    filter.include_duplicates = includeDuplicates_ ? 1 : 0;
    filter.category = catUtf8.isEmpty() ? nullptr : catUtf8.constData();
    filter.query = queryUtf8.isEmpty() ? nullptr : queryUtf8.constData();
    filter.order_by = orderUtf8.isEmpty() ? nullptr : orderUtf8.constData();
    filter.size_min = sizeMin_;
    filter.size_max = sizeMax_;
    filter.date_from = dateFrom_;
    filter.date_to = dateTo_;
    filter.folder_prefix = folderUtf8.isEmpty() ? nullptr : folderUtf8.constData();
    filter.extensions = extUtf8.isEmpty() ? nullptr : extUtf8.constData();

    bool restarted = false;
    int page = std::max(0, targetPage);
    for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
        uint32_t count = 0;
        uint32_t generation = 0;
        const uint32_t offset = static_cast<uint32_t>(page) * kPageSize;
        if (exPageReader_(&filter, offset, kPageSize + 1, exBuffer_.data(), &count, &generation) != 0 ||
            count > kPageSize + 1) {
            continue;
        }
        if (generation != generation_) {
            beginResetModel();
            rows_.clear();
            endResetModel();
            dropSelection();
            generation_ = generation;
            emit generationChanged();
            exPageIndex_ = 0;
            page = 0;
            restarted = true;
            continue;
        }

        uint64_t totalMatching = 0;
        uint32_t countGen = generation;
        if (countReader_ && countReader_(&filter, &totalMatching, &countGen) == 0 && countGen == generation) {
            filteredCount_ = static_cast<int>(std::min<uint64_t>(totalMatching, INT_MAX));
            emit filterChanged();
        }

        const uint32_t shown = std::min(count, kPageSize);
        const bool nextFlag = count > kPageSize;
        bool unchanged = (static_cast<uint32_t>(rows_.size()) == shown);
        if (unchanged) {
            for (uint32_t i = 0; i < shown; ++i) {
                const Row& cur = rows_.at(static_cast<int>(i));
                const bb_file_entry_ex& incoming = exBuffer_[i];
                if (cur.fileId != incoming.base.file_id ||
                    cur.sizeBytes != incoming.base.size_bytes ||
                    cur.confidenceTier != incoming.base.confidence_tier ||
                    cur.status != incoming.status) {
                    unchanged = false;
                    break;
                }
            }
        }
        if (unchanged) {
            hasNext_ = nextFlag;
        } else {
            beginResetModel();
            rows_.clear();
            rows_.reserve(static_cast<qsizetype>(shown));
            for (uint32_t i = 0; i < shown; ++i) {
                rows_.push_back(rowFromEntryEx(exBuffer_[i]));
            }
            hasNext_ = nextFlag;
            endResetModel();
        }
        if (loadFailed_) {
            loadFailed_ = false;
            emit loadFailedChanged();
        }
        return restarted ? Load::Restarted : Load::Loaded;
    }

    loadFailed_ = true;
    emit loadFailedChanged();
    return Load::Failed;
}

void ResultsModel::refreshCategoryCounts()
{
    if (!categoryReader_) {
        return;
    }
    bb_category_counts counts{};
    uint32_t gen = 0;
    if (categoryReader_(&counts, &gen) != 0) {
        return;
    }
    categoryCounts_ = {
        {QStringLiteral("total"), QVariant::fromValue(static_cast<qulonglong>(counts.total))},
        {QStringLiteral("image"), QVariant::fromValue(static_cast<qulonglong>(counts.image))},
        {QStringLiteral("document"), QVariant::fromValue(static_cast<qulonglong>(counts.document))},
        {QStringLiteral("video"), QVariant::fromValue(static_cast<qulonglong>(counts.video))},
        {QStringLiteral("audio"), QVariant::fromValue(static_cast<qulonglong>(counts.audio))},
        {QStringLiteral("archive"), QVariant::fromValue(static_cast<qulonglong>(counts.archive))},
        {QStringLiteral("other"), QVariant::fromValue(static_cast<qulonglong>(counts.other))},
        {QStringLiteral("deleted"), QVariant::fromValue(static_cast<qulonglong>(counts.deleted_count))},
        {QStringLiteral("existing"), QVariant::fromValue(static_cast<qulonglong>(counts.existing_count))},
        {QStringLiteral("reconstructed"), QVariant::fromValue(static_cast<qulonglong>(counts.reconstructed_count))},
    };
    emit categoryCountsChanged();
}

void ResultsModel::refreshFolders()
{
    if (!folderReader_) {
        return;
    }
    constexpr uint32_t kMaxFolders = 200;
    std::vector<bb_folder_entry> buf(kMaxFolders);
    uint32_t count = 0;
    uint32_t gen = 0;
    if (folderReader_(buf.data(), kMaxFolders, &count, &gen) != 0) {
        return;
    }
    QVariantList list;
    list.reserve(static_cast<qsizetype>(count));
    for (uint32_t i = 0; i < count; ++i) {
        list.append(QVariantMap{
            {QStringLiteral("path"), QString::fromUtf8(buf[i].path)},
            {QStringLiteral("fileCount"), QVariant::fromValue(static_cast<qulonglong>(buf[i].file_count))},
            {QStringLiteral("totalBytes"), QVariant::fromValue(static_cast<qulonglong>(buf[i].total_bytes))}
        });
    }
    folders_ = std::move(list);
    emit foldersChanged();
}

int ResultsModel::filteredCount() const
{
    return exPageReader_ ? filteredCount_ : totalCount_;
}

QString ResultsModel::searchQuery() const { return searchQuery_; }
void ResultsModel::setSearchQuery(const QString& q)
{
    if (searchQuery_ == q) return;
    searchQuery_ = q;
    applyFilterChange();
}

QString ResultsModel::extensionFilter() const { return extensionFilter_; }
void ResultsModel::setExtensionFilter(const QString& e)
{
    if (extensionFilter_ == e) return;
    extensionFilter_ = e;
    applyFilterChange();
}

QString ResultsModel::categoryFilter() const { return categoryFilter_; }
void ResultsModel::setCategoryFilter(const QString& c)
{
    if (categoryFilter_ == c) return;
    categoryFilter_ = c;
    applyFilterChange();
}

int ResultsModel::statusFilter() const { return statusFilter_; }
void ResultsModel::setStatusFilter(int s)
{
    if (statusFilter_ == s) return;
    statusFilter_ = s;
    applyFilterChange();
}

QString ResultsModel::sortOrder() const { return sortOrder_; }
void ResultsModel::setSortOrder(const QString& o)
{
    if (sortOrder_ == o) return;
    sortOrder_ = o;
    applyFilterChange();
}

qulonglong ResultsModel::sizeMin() const { return sizeMin_; }
void ResultsModel::setSizeMin(qulonglong v)
{
    if (sizeMin_ == v) return;
    sizeMin_ = v;
    applyFilterChange();
}

qulonglong ResultsModel::sizeMax() const { return sizeMax_; }
void ResultsModel::setSizeMax(qulonglong v)
{
    if (sizeMax_ == v) return;
    sizeMax_ = v;
    applyFilterChange();
}

qint64 ResultsModel::dateFrom() const { return dateFrom_; }
void ResultsModel::setDateFrom(qint64 v)
{
    if (dateFrom_ == v) return;
    dateFrom_ = v;
    applyFilterChange();
}

qint64 ResultsModel::dateTo() const { return dateTo_; }
void ResultsModel::setDateTo(qint64 v)
{
    if (dateTo_ == v) return;
    dateTo_ = v;
    applyFilterChange();
}

bool ResultsModel::includeDuplicates() const { return includeDuplicates_; }
void ResultsModel::setIncludeDuplicates(bool v)
{
    if (includeDuplicates_ == v) return;
    includeDuplicates_ = v;
    applyFilterChange();
}

QString ResultsModel::folderPrefix() const { return folderPrefix_; }
void ResultsModel::setFolderPrefix(const QString& p)
{
    if (folderPrefix_ == p) return;
    folderPrefix_ = p;
    applyFilterChange();
}

QVariantList ResultsModel::folders() const { return folders_; }

QVariantMap ResultsModel::categoryCounts() const { return categoryCounts_; }

int ResultsModel::generation() const
{
    return static_cast<int>(generation_);
}

int ResultsModel::totalCount() const
{
    return totalCount_;
}

bool ResultsModel::loadFailed() const
{
    return loadFailed_;
}

int ResultsModel::pageIndex() const
{
    return exPageReader_ ? exPageIndex_ : (static_cast<int>(cursors_.size()) - 1);
}

bool ResultsModel::hasNext() const
{
    return hasNext_;
}

bool ResultsModel::hasPrev() const
{
    return exPageReader_ ? (exPageIndex_ > 0) : (cursors_.size() > 1);
}

int ResultsModel::pageSize() const
{
    return static_cast<int>(kPageSize);
}
