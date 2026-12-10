#include <QAbstractItemModel>

#include <algorithm>
#include <cstdio>
#include <vector>

#include "results_model.h"

namespace {

int failures = 0;

void check(bool ok, const char* name, long long detail)
{
    if (!ok) {
        std::fprintf(stderr, "RESULTS_PAGING_FAIL %s detail=%lld\n", name, detail);
        ++failures;
    }
}

// Stands in for bb_query_files. Keyset semantics: a read returns up to limit
// ids strictly after the cursor, ascending, tagged with the current generation.
class FakeFacade {
public:
    uint32_t generation = 0;
    std::vector<uint64_t> ids;
    std::vector<uint64_t> cursors;
    int failuresLeft = 0;

    int read(uint64_t after, uint32_t limit, bb_file_entry* out, uint32_t* count, uint32_t* gen)
    {
        cursors.push_back(after);
        if (failuresLeft > 0) {
            --failuresLeft;
            return -1;
        }
        uint32_t n = 0;
        for (uint64_t id : ids) {
            if (id <= after || n == limit) {
                continue;
            }
            out[n] = bb_file_entry{};
            out[n].file_id = id;
            ++n;
        }
        *count = n;
        *gen = generation;
        return 0;
    }

    ResultsModel::PageReader reader()
    {
        return [this](uint64_t after, uint32_t limit, bb_file_entry* out, uint32_t* count,
                      uint32_t* gen) {
            return read(after, limit, out, count, gen);
        };
    }
};

std::vector<uint64_t> idRange(uint64_t first, uint64_t last)
{
    std::vector<uint64_t> ids;
    for (uint64_t id = first; id <= last; ++id) {
        ids.push_back(id);
    }
    return ids;
}

uint64_t fileIdAt(const ResultsModel& model, int row)
{
    return model.data(model.index(row, 0), ResultsModel::FileIdRole).toULongLong();
}

constexpr int kPage = static_cast<int>(ResultsModel::kPageSize);

// Rows are read only when a page is requested, and never exceed the pages read.
void pagedModelLoadsOnlyRequestedPages()
{
    constexpr int kStreamed = 1300;
    FakeFacade facade;
    facade.ids = idRange(1, kStreamed);
    ResultsModel model;
    model.setPageReader(facade.reader());

    model.noteStreamed(kStreamed);
    check(facade.cursors.empty(), "no read before a page is requested",
          static_cast<long long>(facade.cursors.size()));
    check(model.rowCount() == 0, "no rows before a page is requested", model.rowCount());
    check(model.canFetchMore(QModelIndex()), "streamed rows are fetchable", 0);

    for (int page = 1; page <= 3; ++page) {
        model.fetchMore(QModelIndex());
        check(facade.cursors.size() == static_cast<size_t>(page),
              "one read per requested page", page);
        check(model.rowCount() == std::min(page * kPage, kStreamed),
              "loaded rows match requested pages", model.rowCount());
        check(model.rowCount() <= page * kPage,
              "loaded rows exceed fetched pages", page);
    }
    check(!model.canFetchMore(QModelIndex()), "every streamed row is loaded", model.rowCount());
    check(facade.cursors == std::vector<uint64_t>{0, 500, 1000},
          "keyset cursor advances from the last loaded id", 0);
    check(fileIdAt(model, 0) == 1 && fileIdAt(model, kStreamed - 1) == kStreamed,
          "loaded rows are the streamed ids in order", 0);
}

// A page from a newer generation is discarded; the walk restarts at id 0.
void generationMismatchDiscardsAndRefetches()
{
    FakeFacade facade;
    facade.ids = idRange(1, 600);
    ResultsModel model;
    model.setPageReader(facade.reader());
    model.noteStreamed(600);
    model.fetchMore(QModelIndex());
    check(model.generation() == 0 && model.rowCount() == kPage,
          "first page loads at generation 0", model.rowCount());

    // The facade has reset, but the controller's clear is still queued.
    facade.generation = 1;
    facade.ids = idRange(1001, 1600);
    const size_t readsBefore = facade.cursors.size();
    model.fetchMore(QModelIndex());

    check(facade.cursors.size() == readsBefore + 2,
          "mismatch costs exactly one extra read",
          static_cast<long long>(facade.cursors.size() - readsBefore));
    check(facade.cursors.size() > readsBefore + 1 && facade.cursors[readsBefore + 1] == 0,
          "refetch starts at after_file_id 0", 0);
    check(model.generation() == 1, "model adopts the page generation", model.generation());
    check(model.rowCount() == kPage, "only the new generation is held", model.rowCount());
    check(fileIdAt(model, 0) == 1001 && fileIdAt(model, kPage - 1) == 1500,
          "no id from the discarded generation survives", fileIdAt(model, 0));
}

// Streamed batches advance the count and make rows fetchable, with no row copies.
void totalCountTracksStreamedBatchesWithoutRowCopies()
{
    FakeFacade facade;
    facade.ids = idRange(1, 5);
    ResultsModel model;
    model.setPageReader(facade.reader());
    model.noteStreamed(2);
    model.noteStreamed(3);
    check(model.totalCount() == 5, "count sums the streamed batches", model.totalCount());
    check(model.rowCount() == 0, "streamed batches hold no rows", model.rowCount());
    check(facade.cursors.empty(), "streamed batches cause no reads",
          static_cast<long long>(facade.cursors.size()));

    model.clearResults();
    check(model.totalCount() == 0 && model.rowCount() == 0,
          "clear resets count and rows", model.totalCount());
}

// A failing read is retried a bounded number of times, then surfaced; never spins.
void negativeReturnRetriesThenSurfacesError()
{
    FakeFacade stuck;
    stuck.ids = idRange(1, 100);
    stuck.failuresLeft = 100;
    ResultsModel model;
    model.setPageReader(stuck.reader());
    model.noteStreamed(100);
    model.fetchMore(QModelIndex());
    check(stuck.cursors.size() == 3, "three attempts, then stop",
          static_cast<long long>(stuck.cursors.size()));
    check(model.rowCount() == 0, "a failed read loads no rows", model.rowCount());
    check(model.loadFailed(), "the failure is surfaced", 0);
    check(!model.canFetchMore(QModelIndex()), "a failed model stops asking for pages", 0);
    model.fetchMore(QModelIndex());
    check(stuck.cursors.size() == 3, "no read while in the error state",
          static_cast<long long>(stuck.cursors.size()));

    // The facade recovers; the next streamed batch re-arms the read.
    stuck.failuresLeft = 0;
    model.noteStreamed(1);
    check(model.canFetchMore(QModelIndex()), "a new batch re-arms the read", 0);
    model.fetchMore(QModelIndex());
    check(model.rowCount() == 100 && !model.loadFailed(),
          "the re-armed read loads rows", model.rowCount());

    FakeFacade flaky;
    flaky.ids = idRange(1, 100);
    flaky.failuresLeft = 1;
    ResultsModel recovered;
    recovered.setPageReader(flaky.reader());
    recovered.noteStreamed(100);
    recovered.fetchMore(QModelIndex());
    check(flaky.cursors.size() == 2, "one transient failure is absorbed by a retry",
          static_cast<long long>(flaky.cursors.size()));
    check(recovered.rowCount() == 100 && !recovered.loadFailed(),
          "the retried page loads", recovered.rowCount());
}

} // namespace

int main()
{
    pagedModelLoadsOnlyRequestedPages();
    generationMismatchDiscardsAndRefetches();
    totalCountTracksStreamedBatchesWithoutRowCopies();
    negativeReturnRetriesThenSurfacesError();
    if (failures != 0) {
        return 1;
    }
    std::printf("RESULTS_PAGING_OK\n");
    return 0;
}
