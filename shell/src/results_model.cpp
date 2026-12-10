#include "results_model.h"

#include <utility>
#include <vector>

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
        {TypeTagRole, "typeTag"}
    };
}

bool ResultsModel::canFetchMore(const QModelIndex& parent) const
{
    return !parent.isValid() && pageReader_ && !loadFailed_ && rows_.size() < totalCount_;
}

void ResultsModel::fetchMore(const QModelIndex& parent)
{
    if (!canFetchMore(parent)) {
        return;
    }

    uint64_t cursor = rows_.isEmpty() ? 0 : rows_.last().fileId;
    for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
        std::vector<bb_file_entry> page(kPageSize);
        uint32_t count = 0;
        uint32_t generation = 0;
        // A count past the buffer breaks the reader contract; treat it as a failed read.
        if (pageReader_(cursor, kPageSize, page.data(), &count, &generation) != 0 ||
            count > kPageSize) {
            continue;
        }

        if (generation != generation_) {
            // Rows of another generation carry ids that are invalid here.
            // Drop what is loaded and walk again from the first row.
            beginResetModel();
            rows_.clear();
            endResetModel();
            generation_ = generation;
            emit generationChanged();
            cursor = 0;
            continue;
        }

        // An empty page is not an error: a RESET that invalidates this
        // generation may still be queued behind this read.
        if (count > 0) {
            const int first = rows_.size();
            beginInsertRows(QModelIndex(), first, first + static_cast<int>(count) - 1);
            for (uint32_t i = 0; i < count; ++i) {
                rows_.push_back(rowFromEntry(page[i]));
            }
            endInsertRows();
        }
        return;
    }

    loadFailed_ = true;
    emit loadFailedChanged();
}

void ResultsModel::setPageReader(PageReader reader)
{
    pageReader_ = std::move(reader);
}

void ResultsModel::noteStreamed(int count)
{
    totalCount_ += count;
    emit totalCountChanged();
    // A failed read is retried on the next batch, not held for the whole scan.
    if (loadFailed_) {
        loadFailed_ = false;
        emit loadFailedChanged();
    }
}

void ResultsModel::clearResults()
{
    beginResetModel();
    rows_.clear();
    endResetModel();
    if (totalCount_ != 0) {
        totalCount_ = 0;
        emit totalCountChanged();
    }
    if (loadFailed_) {
        loadFailed_ = false;
        emit loadFailedChanged();
    }
}

void ResultsModel::loadNextPage()
{
    fetchMore(QModelIndex());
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
