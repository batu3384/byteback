#include "results_model.h"

#include <algorithm>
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

} // namespace

ResultsModel::ResultsModel(QObject* parent)
    : QAbstractListModel(parent)
    , buffer_(kPageSize + 1)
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
        {SelectedRole, "selected"}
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
        emit selectionChanged();
    }
}

void ResultsModel::setPageReader(PageReader reader)
{
    pageReader_ = std::move(reader);
}

void ResultsModel::noteStreamed(int count)
{
    totalCount_ += count;
    emit totalCountChanged();
}

void ResultsModel::clearResults()
{
    beginResetModel();
    rows_.clear();
    endResetModel();
    dropSelection();
    cursors_ = {0};
    hasNext_ = false;
    if (totalCount_ != 0) {
        totalCount_ = 0;
        emit totalCountChanged();
    }
    if (loadFailed_) {
        loadFailed_ = false;
        emit loadFailedChanged();
    }
    emit pageChanged();
}

void ResultsModel::reload()
{
    loadPage(cursors_.last());
    emit pageChanged();
}

void ResultsModel::nextPage()
{
    if (!hasNext_ || rows_.isEmpty()) {
        return;
    }
    const uint64_t cursor = rows_.last().fileId;
    if (loadPage(cursor) == Load::Loaded) {
        cursors_.push_back(cursor);
    }
    emit pageChanged();
}

void ResultsModel::prevPage()
{
    if (cursors_.size() < 2) {
        return;
    }
    if (loadPage(cursors_[cursors_.size() - 2]) == Load::Loaded) {
        cursors_.pop_back();
    }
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
    };
}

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
    return static_cast<int>(cursors_.size()) - 1;
}

bool ResultsModel::hasNext() const
{
    return hasNext_;
}

bool ResultsModel::hasPrev() const
{
    return cursors_.size() > 1;
}

int ResultsModel::pageSize() const
{
    return static_cast<int>(kPageSize);
}
