#include "results_model.h"

#include <algorithm>
#include <climits>
#include <cstring>
#include <utility>

namespace {

QString normalizeFolderPath(const QString& raw)
{
    const QString trimmed = raw.trimmed();
    if (trimmed.isEmpty()) {
        return {};
    }
    QString s = trimmed;
    s.replace(QLatin1Char('\\'), QLatin1Char('/'));
    QString collapsed;
    collapsed.reserve(s.size() + 1);
    if (!s.startsWith(QLatin1Char('/'))) {
        collapsed.append(QLatin1Char('/'));
    }
    bool prevSlash = false;
    for (QChar ch : s) {
        if (ch == QLatin1Char('/')) {
            if (!prevSlash) {
                collapsed.append(ch);
                prevSlash = true;
            }
        } else {
            collapsed.append(ch);
            prevSlash = false;
        }
    }
    while (collapsed.size() > 1 && collapsed.endsWith(QLatin1Char('/'))) {
        collapsed.chop(1);
    }
    return collapsed;
}

QString parentFolderOfPath(const QString& filePath)
{
    const QString norm = normalizeFolderPath(filePath);
    if (norm.isEmpty()) {
        return {};
    }
    if (norm == QLatin1String("/")) {
        return QStringLiteral("/");
    }
    const qsizetype slash = norm.lastIndexOf(QLatin1Char('/'));
    if (slash <= 0) {
        return QStringLiteral("/");
    }
    return norm.left(slash);
}

bool isVirtualForensicRoot(const QString& segment)
{
    const QString low = segment.toLower();
    return low == QLatin1String("recovered_raw") ||
           low == QLatin1String("orphans") ||
           low == QLatin1String("lost") ||
           low == QLatin1String("lost+found") ||
           low == QLatin1String("dup_of") ||
           low == QLatin1String("raw_carved") ||
           low == QLatin1String("carved") ||
           low == QLatin1String("reconstructed") ||
           low == QLatin1String("unallocated") ||
           low == QLatin1String("deleted");
}

QString virtualRootDisplayName(const QString& segment)
{
    const QString low = segment.toLower();
    if (low == QLatin1String("recovered_raw") ||
        low == QLatin1String("raw_carved") ||
        low == QLatin1String("carved") ||
        low == QLatin1String("reconstructed")) {
        return QStringLiteral("Reconstructed files");
    }
    if (low == QLatin1String("orphans")) {
        return QStringLiteral("Orphaned files");
    }
    if (low == QLatin1String("lost") || low == QLatin1String("lost+found")) {
        return QStringLiteral("Lost files");
    }
    if (low == QLatin1String("dup_of")) {
        return QStringLiteral("Duplicate files");
    }
    if (low == QLatin1String("unallocated") || low == QLatin1String("deleted")) {
        return QStringLiteral("Deleted files");
    }
    return segment;
}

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
        untrackSelectedFolder(r.fileId);
    } else {
        selected_.insert(r.fileId, r.name);
        trackSelectedFolder(r.fileId, parentFolderOfPath(r.path));
    }
    emit dataChanged(index(row, 0), index(row, 0), {SelectedRole});
    selectedBytesCacheValid_ = false;
    updateFolderCheckStates(true);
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
        trackSelectedFolder(r.fileId, parentFolderOfPath(r.path));
    }
    emit dataChanged(index(lo, 0), index(hi, 0), {SelectedRole});
    selectedBytesCacheValid_ = false;
    updateFolderCheckStates(true);
    emit selectionChanged();
}

void ResultsModel::setPageSelected(bool selected)
{
    for (const Row& r : rows_) {
        if (selected) {
            selected_.insert(r.fileId, r.name);
            trackSelectedFolder(r.fileId, parentFolderOfPath(r.path));
        } else {
            selected_.remove(r.fileId);
            untrackSelectedFolder(r.fileId);
        }
    }
    if (!rows_.isEmpty()) {
        emit dataChanged(index(0, 0), index(rows_.size() - 1, 0), {SelectedRole});
    }
    selectedBytesCacheValid_ = false;
    updateFolderCheckStates(true);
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
    if (!selected_.isEmpty() || !selectedFolderById_.isEmpty()) {
        selected_.clear();
        clearTrackedFolders();
        selectedBytesCacheValid_ = false;
        updateFolderCheckStates(true);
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
    folders_.clear();
    folderNodes_.clear();
    rootFolderIndices_.clear();
    folderIndexByLower_.clear();
    expandedFolders_.clear();
    folderTreeNodes_.clear();
    folderTreeExpansionInitialized_ = false;
    dropSelection();
    cursors_ = {0};
    exPageIndex_ = 0;
    hasNext_ = false;
    filteredCount_ = 0;
    categoryCounts_.clear();
    folderPrefix_.clear();
    extensionFilter_.clear();
    metaLoaded_ = false;
    lastMetaTotalCount_ = -1;
    lastMetaFilteredCount_ = -1;
    filterDirtySinceLive_ = false;
    lastExtendedLoadChanged_ = false;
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
        const Load res = loadExtendedPage(exPageIndex_);
        refreshCategoryCounts();
        refreshFolders();
        if (res != Load::Failed) {
            metaLoaded_ = true;
            metaGeneration_ = generation_;
            lastMetaTotalCount_ = totalCount_;
            lastMetaFilteredCount_ = filteredCount_;
            filterDirtySinceLive_ = false;
        }
    } else {
        loadPage(cursors_.last());
    }
    emit pagingChanged();
    emit pageChanged();
}

void ResultsModel::refreshLive()
{
    if (loading_ || liveRefreshBusy_) {
        return;
    }
    struct LiveBusy {
        ResultsModel* self;
        explicit LiveBusy(ResultsModel* s) : self(s)
        {
            self->liveRefreshBusy_ = true;
            emit self->liveRefreshBusyChanged();
        }
        ~LiveBusy()
        {
            self->liveRefreshBusy_ = false;
            emit self->liveRefreshBusyChanged();
        }
    } liveBusy{this};

    if (exPageReader_) {
        if (metaLoaded_ && metaGeneration_ == generation_ && !filterDirtySinceLive_ &&
            totalCount_ > 0 && totalCount_ == lastMetaTotalCount_) {
            emit pagingChanged();
            return;
        }
        const uint32_t prevGen = generation_;
        const int prevFiltered = filteredCount_;
        const Load res = loadExtendedPage(exPageIndex_);
        const bool changed = !metaLoaded_ || metaGeneration_ != generation_ ||
                             prevGen != generation_ || prevFiltered != filteredCount_ ||
                             totalCount_ != lastMetaTotalCount_ || lastExtendedLoadChanged_ ||
                             filterDirtySinceLive_;
        if (res != Load::Failed && changed) {
            refreshCategoryCounts();
            refreshFolders();
            metaLoaded_ = true;
            metaGeneration_ = generation_;
            lastMetaTotalCount_ = totalCount_;
            lastMetaFilteredCount_ = filteredCount_;
            filterDirtySinceLive_ = false;
        }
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
            folderTreeExpansionInitialized_ = false;
            metaLoaded_ = false;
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
        if (!selected_.isEmpty()) {
            for (const Row& r : rows_) {
                if (selected_.contains(r.fileId)) {
                    trackSelectedFolder(r.fileId, parentFolderOfPath(r.path));
                }
            }
            updateFolderCheckStates(true);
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
            trackSelectedFolder(fileId, parentFolderOfPath(rows_.at(i).path));
            emit dataChanged(index(i, 0), index(i, 0), {SelectedRole});
            break;
        }
    }
    selectedBytesCacheValid_ = false;
    updateFolderCheckStates(true);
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

void ResultsModel::populateFilter(ActiveFilterStorage& af, const QString* folderPrefixOverride) const
{
    af.category = categoryFilter_.toUtf8();
    af.query = searchQuery_.trimmed().toUtf8();
    af.orderBy = sortOrder_.toUtf8();
    af.folderPrefix = folderPrefixOverride ? folderPrefixOverride->trimmed().toUtf8()
                                           : folderPrefix_.trimmed().toUtf8();
    af.extensions = extensionFilter_.trimmed().toUtf8();
    af.filter = bb_file_filter{};
    af.filter.status = statusFilter_;
    af.filter.include_duplicates = includeDuplicates_ ? 1 : 0;
    af.filter.category = af.category.isEmpty() ? nullptr : af.category.constData();
    af.filter.query = af.query.isEmpty() ? nullptr : af.query.constData();
    af.filter.order_by = af.orderBy.isEmpty() ? nullptr : af.orderBy.constData();
    af.filter.size_min = sizeMin_;
    af.filter.size_max = sizeMax_;
    af.filter.date_from = dateFrom_;
    af.filter.date_to = dateTo_;
    af.filter.folder_prefix = af.folderPrefix.isEmpty() ? nullptr : af.folderPrefix.constData();
    af.filter.extensions = af.extensions.isEmpty() ? nullptr : af.extensions.constData();
}

void ResultsModel::selectAllMatching()
{
    if (!idReader_) {
        setPageSelected(true);
        return;
    }
    ActiveFilterStorage af;
    populateFilter(af);

    // When the matching set is moderate (<= 5000), fetch real filenames and
    // paths via exPageReader_ so RecoveryPage never shows synthetic names and
    // folder tri-state counts stay exact across pages.
    if (exPageReader_ && filteredCount_ > 0 && filteredCount_ <= 5000) {
        constexpr uint32_t kBatch = 500;
        std::vector<bb_file_entry_ex> batch(kBatch);
        uint32_t offset = 0;
        while (offset < static_cast<uint32_t>(filteredCount_)) {
            uint32_t count = 0;
            uint32_t gen = 0;
            if (exPageReader_(&af.filter, offset, kBatch, batch.data(), &count, &gen) != 0) {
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
                trackSelectedFolder(fid, parentFolderOfPath(QString::fromUtf8(batch[i].base.path)));
            }
            offset += count;
            if (count < kBatch) break;
        }
        if (!rows_.isEmpty()) {
            emit dataChanged(index(0, 0), index(rows_.size() - 1, 0), {SelectedRole});
        }
        selectedBytesCacheValid_ = false;
        updateFolderCheckStates(true);
        emit selectionChanged();
        return;
    }

    constexpr uint32_t kMaxSelect = 100000;
    std::vector<uint64_t> ids(kMaxSelect);
    uint32_t count = 0;
    uint32_t generation = 0;
    if (idReader_(&af.filter, ids.data(), kMaxSelect, &count, &generation) != 0) {
        return;
    }
    if (generation != generation_) {
        reload();
        return;
    }
    const QString fallbackFolder = normalizeFolderPath(folderPrefix_);
    for (uint32_t i = 0; i < count; ++i) {
        if (!selected_.contains(ids[i])) {
            selected_.insert(ids[i], tr("File #") + QString::number(ids[i]));
        }
        if (!fallbackFolder.isEmpty() && !selectedFolderById_.contains(ids[i])) {
            trackSelectedFolder(ids[i], fallbackFolder);
        }
    }
    for (const Row& r : rows_) {
        if (selected_.contains(r.fileId)) {
            selected_.insert(r.fileId, r.name);
            trackSelectedFolder(r.fileId, parentFolderOfPath(r.path));
        }
    }
    if (!rows_.isEmpty()) {
        emit dataChanged(index(0, 0), index(rows_.size() - 1, 0), {SelectedRole});
    }
    selectedBytesCacheValid_ = false;
    updateFolderCheckStates(true);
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
    if (!idReader_ || folderPrefix.trimmed().isEmpty()) {
        return;
    }
    const QString normalizedPrefix = normalizeFolderPath(folderPrefix);
    ActiveFilterStorage af;
    populateFilter(af, &normalizedPrefix);

    constexpr uint32_t kMaxSelect = 100000;
    std::vector<uint64_t> ids(kMaxSelect);
    uint32_t count = 0;
    uint32_t generation = 0;
    if (idReader_(&af.filter, ids.data(), kMaxSelect, &count, &generation) != 0) {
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
        QHash<uint64_t, const Row*> loadedById;
        loadedById.reserve(rows_.size());
        for (const Row& r : rows_) {
            loadedById.insert(r.fileId, &r);
        }

        QHash<uint64_t, QString> resolvedName;
        QHash<uint64_t, QString> resolvedFolder;
        uint32_t missingCount = 0;
        for (uint32_t i = 0; i < count; ++i) {
            if (!loadedById.contains(ids[i])) {
                ++missingCount;
            }
        }
        // Resolve exact child paths and names for off-page ids when the folder
        // slice is moderate, so descendant check states and RecoveryPage names
        // remain exact.
        if (missingCount > 0 && exPageReader_ && count <= 5000) {
            QSet<uint64_t> idSet;
            idSet.reserve(static_cast<qsizetype>(count));
            for (uint32_t i = 0; i < count; ++i) {
                idSet.insert(ids[i]);
            }
            constexpr uint32_t kBatch = 500;
            std::vector<bb_file_entry_ex> batch(kBatch);
            uint32_t offset = 0;
            for (int iter = 0; iter < 12 && offset < count && static_cast<uint32_t>(resolvedFolder.size()) < missingCount; ++iter) {
                uint32_t n = 0;
                uint32_t gen = 0;
                if (exPageReader_(&af.filter, offset, kBatch, batch.data(), &n, &gen) != 0 ||
                    gen != generation_ || n == 0) {
                    break;
                }
                for (uint32_t j = 0; j < n; ++j) {
                    const uint64_t fid = batch[j].base.file_id;
                    if (!idSet.contains(fid) || loadedById.contains(fid)) {
                        continue;
                    }
                    const QString nm = QString::fromUtf8(batch[j].base.name);
                    if (!nm.isEmpty()) {
                        resolvedName.insert(fid, nm);
                    }
                    const QString pf = parentFolderOfPath(QString::fromUtf8(batch[j].base.path));
                    if (!pf.isEmpty()) {
                        resolvedFolder.insert(fid, pf);
                    }
                }
                offset += n;
                if (n < kBatch) {
                    break;
                }
            }
        }

        for (uint32_t i = 0; i < count; ++i) {
            const uint64_t fid = ids[i];
            if (const Row* r = loadedById.value(fid, nullptr)) {
                selected_.insert(fid, r->name);
                const QString pf = parentFolderOfPath(r->path);
                trackSelectedFolder(fid, pf.isEmpty() ? normalizedPrefix : pf);
            } else {
                const QString nm = resolvedName.value(fid);
                if (!nm.isEmpty()) {
                    selected_.insert(fid, nm);
                } else if (!selected_.contains(fid)) {
                    selected_.insert(fid, tr("File #") + QString::number(fid));
                }
                const QString pf = resolvedFolder.value(fid);
                trackSelectedFolder(fid, pf.isEmpty() ? normalizedPrefix : pf);
            }
        }
    } else {
        for (uint32_t i = 0; i < count; ++i) {
            selected_.remove(ids[i]);
            untrackSelectedFolder(ids[i]);
        }
    }
    if (!rows_.isEmpty()) {
        emit dataChanged(index(0, 0), index(rows_.size() - 1, 0), {SelectedRole});
    }
    selectedBytesCacheValid_ = false;
    updateFolderCheckStates(true);
    emit selectionChanged();
}

void ResultsModel::toggleFolderExpanded(const QString& folderPath)
{
    const QString norm = normalizeFolderPath(folderPath);
    if (norm.isEmpty()) {
        return;
    }
    const auto it = folderIndexByLower_.constFind(norm.toLower());
    if (it == folderIndexByLower_.constEnd()) {
        return;
    }
    const FolderNode& node = folderNodes_.at(it.value());
    if (node.children.isEmpty()) {
        return;
    }
    folderTreeExpansionInitialized_ = true;
    if (expandedFolders_.contains(node.path)) {
        expandedFolders_.remove(node.path);
    } else {
        expandedFolders_.insert(node.path);
    }
    rebuildVisibleFolderTree();
    emit foldersChanged();
}

void ResultsModel::setAllFoldersExpanded(bool expanded)
{
    folderTreeExpansionInitialized_ = true;
    if (expanded) {
        for (const FolderNode& node : folderNodes_) {
            if (!node.children.isEmpty()) {
                expandedFolders_.insert(node.path);
            }
        }
    } else {
        expandedFolders_.clear();
    }
    rebuildVisibleFolderTree();
    emit foldersChanged();
}

int ResultsModel::folderCheckState(const QString& folderPath) const
{
    const QString norm = normalizeFolderPath(folderPath);
    if (norm.isEmpty()) {
        return 0;
    }
    const auto it = folderIndexByLower_.constFind(norm.toLower());
    if (it == folderIndexByLower_.constEnd()) {
        return 0;
    }
    return folderNodes_.at(it.value()).checkState;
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
    if (selected_.isEmpty() && selectedFolderById_.isEmpty()) {
        return;
    }
    selected_.clear();
    clearTrackedFolders();
    if (!rows_.isEmpty()) {
        emit dataChanged(index(0, 0), index(rows_.size() - 1, 0), {SelectedRole});
    }
    selectedBytesCacheValid_ = false;
    updateFolderCheckStates(true);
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
    filterDirtySinceLive_ = true;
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

    ActiveFilterStorage af;
    populateFilter(af);

    bool restarted = false;
    int page = std::max(0, targetPage);
    for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
        uint32_t count = 0;
        uint32_t generation = 0;
        const uint32_t offset = static_cast<uint32_t>(page) * kPageSize;
        if (exPageReader_(&af.filter, offset, kPageSize + 1, exBuffer_.data(), &count, &generation) != 0 ||
            count > kPageSize + 1) {
            continue;
        }
        if (generation != generation_) {
            beginResetModel();
            rows_.clear();
            endResetModel();
            dropSelection();
            folderTreeExpansionInitialized_ = false;
            metaLoaded_ = false;
            generation_ = generation;
            emit generationChanged();
            exPageIndex_ = 0;
            page = 0;
            restarted = true;
            continue;
        }

        uint64_t totalMatching = 0;
        uint32_t countGen = generation;
        if (countReader_ && countReader_(&af.filter, &totalMatching, &countGen) == 0 && countGen == generation) {
            filteredCount_ = static_cast<int>(std::min<uint64_t>(totalMatching, static_cast<uint64_t>(INT_MAX)));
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
        lastExtendedLoadChanged_ = !unchanged || restarted;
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
        if (!selected_.isEmpty()) {
            for (const Row& r : rows_) {
                if (selected_.contains(r.fileId)) {
                    if (!r.name.isEmpty()) {
                        selected_.insert(r.fileId, r.name);
                    }
                    trackSelectedFolder(r.fileId, parentFolderOfPath(r.path));
                }
            }
            updateFolderCheckStates(true);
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
    QVariantMap nextCounts = {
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
    if (nextCounts == categoryCounts_) {
        return;
    }
    categoryCounts_ = std::move(nextCounts);
    emit categoryCountsChanged();
}

void ResultsModel::refreshFolders()
{
    if (!folderReader_) {
        return;
    }
    constexpr uint32_t kMaxFolders = 500;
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
    if (list == folders_ && (count == 0 || !folderNodes_.isEmpty())) {
        return;
    }
    folders_ = std::move(list);
    rebuildFolderTree(buf, count);
    emit foldersChanged();
}

void ResultsModel::rebuildFolderTree(const std::vector<bb_folder_entry>& entries, uint32_t count)
{
    folderNodes_.clear();
    rootFolderIndices_.clear();
    folderIndexByLower_.clear();

    auto ensureNode = [&](const QString& path, const QString& name, int parentIdx,
                          int depth, bool isVirtual) -> int {
        const QString lower = path.toLower();
        const auto existing = folderIndexByLower_.constFind(lower);
        if (existing != folderIndexByLower_.constEnd()) {
            return existing.value();
        }
        const int idx = static_cast<int>(folderNodes_.size());
        FolderNode node;
        node.path = path;
        node.lowerPath = lower;
        node.name = name;
        node.parentIndex = parentIdx;
        node.depth = depth;
        node.isVirtualRoot = isVirtual;
        folderNodes_.push_back(std::move(node));
        folderIndexByLower_.insert(lower, idx);
        if (parentIdx >= 0) {
            folderNodes_[parentIdx].children.push_back(idx);
        } else {
            rootFolderIndices_.push_back(idx);
        }
        return idx;
    };

    for (uint32_t i = 0; i < count; ++i) {
        const QString rawPath = QString::fromUtf8(entries[i].path);
        const QString norm = rawPath.trimmed().isEmpty()
            ? QStringLiteral("/")
            : normalizeFolderPath(rawPath);
        if (norm == QLatin1String("/")) {
            const int idx = ensureNode(QStringLiteral("/"), QStringLiteral("/"), -1, 0, false);
            folderNodes_[idx].directCount += entries[i].file_count;
            folderNodes_[idx].directBytes += entries[i].total_bytes;
            continue;
        }
        const QStringList parts = norm.mid(1).split(QLatin1Char('/'), Qt::SkipEmptyParts);
        QString curPath;
        int parentIdx = -1;
        for (int d = 0; d < parts.size(); ++d) {
            curPath += QLatin1Char('/') + parts.at(d);
            const bool isVirtual = (d == 0) && isVirtualForensicRoot(parts.at(d));
            const QString displayName = isVirtual ? virtualRootDisplayName(parts.at(d)) : parts.at(d);
            parentIdx = ensureNode(curPath, displayName, parentIdx, d, isVirtual);
        }
        if (parentIdx >= 0) {
            folderNodes_[parentIdx].directCount += entries[i].file_count;
            folderNodes_[parentIdx].directBytes += entries[i].total_bytes;
        }
    }

    auto aggregate = [&](auto&& self, int idx) -> void {
        uint64_t files = folderNodes_[idx].directCount;
        uint64_t bytes = folderNodes_[idx].directBytes;
        for (int childIdx : folderNodes_[idx].children) {
            self(self, childIdx);
            files += folderNodes_[childIdx].totalCount;
            bytes += folderNodes_[childIdx].totalBytes;
        }
        folderNodes_[idx].totalCount = files;
        folderNodes_[idx].totalBytes = bytes;
    };
    for (int rootIdx : rootFolderIndices_) {
        aggregate(aggregate, rootIdx);
    }

    auto rootCmp = [&](int aIdx, int bIdx) {
        const FolderNode& a = folderNodes_.at(aIdx);
        const FolderNode& b = folderNodes_.at(bIdx);
        if (a.isVirtualRoot != b.isVirtualRoot) {
            return !a.isVirtualRoot;
        }
        if (a.totalCount != b.totalCount) {
            return a.totalCount > b.totalCount;
        }
        const int nameCmp = QString::compare(a.name, b.name, Qt::CaseInsensitive);
        if (nameCmp != 0) {
            return nameCmp < 0;
        }
        return a.path < b.path;
    };
    auto childCmp = [&](int aIdx, int bIdx) {
        const FolderNode& a = folderNodes_.at(aIdx);
        const FolderNode& b = folderNodes_.at(bIdx);
        if (a.totalCount != b.totalCount) {
            return a.totalCount > b.totalCount;
        }
        const int nameCmp = QString::compare(a.name, b.name, Qt::CaseInsensitive);
        if (nameCmp != 0) {
            return nameCmp < 0;
        }
        return a.path < b.path;
    };
    std::sort(rootFolderIndices_.begin(), rootFolderIndices_.end(), rootCmp);
    for (FolderNode& node : folderNodes_) {
        if (node.children.size() > 1) {
            std::sort(node.children.begin(), node.children.end(), childCmp);
        }
    }

    if (!folderTreeExpansionInitialized_ && !rootFolderIndices_.isEmpty()) {
        folderTreeExpansionInitialized_ = true;
        if (rootFolderIndices_.size() <= 8) {
            for (int rootIdx : rootFolderIndices_) {
                if (!folderNodes_.at(rootIdx).children.isEmpty()) {
                    expandedFolders_.insert(folderNodes_.at(rootIdx).path);
                }
            }
        } else {
            for (int rootIdx : rootFolderIndices_) {
                if (!folderNodes_.at(rootIdx).children.isEmpty()) {
                    expandedFolders_.insert(folderNodes_.at(rootIdx).path);
                    break;
                }
            }
        }
    }

    updateFolderCheckStates(false);
    rebuildVisibleFolderTree();
}

void ResultsModel::rebuildVisibleFolderTree()
{
    QVariantList visible;
    visible.reserve(folderNodes_.size());
    auto visit = [&](auto&& self, int idx) -> void {
        const FolderNode& node = folderNodes_.at(idx);
        const bool hasChildren = !node.children.isEmpty();
        const bool expanded = hasChildren && expandedFolders_.contains(node.path);
        visible.append(QVariantMap{
            {QStringLiteral("path"), node.path},
            {QStringLiteral("name"), node.name},
            {QStringLiteral("depth"), node.depth},
            {QStringLiteral("fileCount"), QVariant::fromValue(static_cast<qulonglong>(node.totalCount))},
            {QStringLiteral("directCount"), QVariant::fromValue(static_cast<qulonglong>(node.directCount))},
            {QStringLiteral("totalBytes"), QVariant::fromValue(static_cast<qulonglong>(node.totalBytes))},
            {QStringLiteral("hasChildren"), hasChildren},
            {QStringLiteral("expanded"), expanded},
            {QStringLiteral("checkState"), node.checkState},
            {QStringLiteral("isVirtualRoot"), node.isVirtualRoot}
        });
        if (expanded) {
            for (int childIdx : node.children) {
                self(self, childIdx);
            }
        }
    };
    for (int rootIdx : rootFolderIndices_) {
        visit(visit, rootIdx);
    }
    folderTreeNodes_ = std::move(visible);
}

bool ResultsModel::updateFolderCheckStates(bool emitIfChanged)
{
    if (folderNodes_.isEmpty()) {
        return false;
    }

    QHash<QString, uint64_t> subtreeSel;
    subtreeSel.reserve(selectedCountByFolder_.size() * 2);
    for (auto it = selectedCountByFolder_.constBegin(); it != selectedCountByFolder_.constEnd(); ++it) {
        if (it.value() <= 0) {
            continue;
        }
        const uint64_t cnt = static_cast<uint64_t>(it.value());
        const QString& key = it.key();
        subtreeSel[key] += cnt;
        if (key != QLatin1String("/")) {
            qsizetype slash = key.lastIndexOf(QLatin1Char('/'));
            while (slash > 0) {
                const QString anc = key.left(slash);
                subtreeSel[anc] += cnt;
                slash = anc.lastIndexOf(QLatin1Char('/'));
            }
        }
    }

    bool anyChanged = false;
    auto assignState = [&](auto&& self, int idx, bool parentForcedFull) -> void {
        FolderNode& node = folderNodes_[idx];
        const uint64_t sel = subtreeSel.value(node.lowerPath, 0);
        const uint64_t directSel = static_cast<uint64_t>(selectedCountByFolder_.value(node.lowerPath, 0));
        int nextState = 0;
        if (parentForcedFull && sel == 0) {
            nextState = 2;
        } else if (sel == 0) {
            nextState = 0;
        } else if (node.totalCount > 0 && sel >= node.totalCount) {
            nextState = 2;
        } else {
            nextState = 1;
        }
        if (node.checkState != nextState) {
            node.checkState = nextState;
            anyChanged = true;
        }
        const bool childForcedFull = parentForcedFull || (nextState == 2 && directSel > node.directCount);
        for (int childIdx : node.children) {
            self(self, childIdx, childForcedFull);
        }
    };
    for (int rootIdx : rootFolderIndices_) {
        assignState(assignState, rootIdx, false);
    }

    if (anyChanged) {
        rebuildVisibleFolderTree();
        if (emitIfChanged) {
            emit foldersChanged();
        }
    }
    return anyChanged;
}

void ResultsModel::trackSelectedFolder(uint64_t fileId, const QString& normalizedFolder)
{
    if (normalizedFolder.isEmpty()) {
        return;
    }
    const QString key = normalizedFolder.toLower();
    auto it = selectedFolderById_.find(fileId);
    if (it != selectedFolderById_.end()) {
        if (it.value() == key) {
            return;
        }
        auto cntIt = selectedCountByFolder_.find(it.value());
        if (cntIt != selectedCountByFolder_.end()) {
            if (--(*cntIt) <= 0) {
                selectedCountByFolder_.erase(cntIt);
            }
        }
        it.value() = key;
    } else {
        selectedFolderById_.insert(fileId, key);
    }
    selectedCountByFolder_[key] += 1;
}

void ResultsModel::untrackSelectedFolder(uint64_t fileId)
{
    auto it = selectedFolderById_.find(fileId);
    if (it == selectedFolderById_.end()) {
        return;
    }
    auto cntIt = selectedCountByFolder_.find(it.value());
    if (cntIt != selectedCountByFolder_.end()) {
        if (--(*cntIt) <= 0) {
            selectedCountByFolder_.erase(cntIt);
        }
    }
    selectedFolderById_.erase(it);
}

void ResultsModel::clearTrackedFolders()
{
    selectedFolderById_.clear();
    selectedCountByFolder_.clear();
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

QVariantList ResultsModel::folderTreeNodes() const { return folderTreeNodes_; }

QVariantMap ResultsModel::categoryCounts() const { return categoryCounts_; }

bool ResultsModel::liveRefreshBusy() const { return liveRefreshBusy_; }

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
