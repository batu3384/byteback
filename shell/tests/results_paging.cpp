#include <QAbstractItemModel>
#include <QObject>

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

// One page is on screen at a time; next and previous walk the keyset cursors.
void pageNavigationHoldsOnePage()
{
    constexpr int kStreamed = 1300;
    FakeFacade facade;
    facade.ids = idRange(1, kStreamed);
    ResultsModel model;
    model.setPageReader(facade.reader());
    model.noteStreamed(kStreamed);
    check(facade.cursors.empty() && model.rowCount() == 0, "no read before a page is requested", 0);

    model.reload();
    check(model.rowCount() == kPage && model.pageIndex() == 0, "first page holds one page", model.rowCount());
    check(model.hasNext() && !model.hasPrev(), "first page offers only next", 0);

    model.nextPage();
    check(model.rowCount() == kPage && fileIdAt(model, 0) == 501 && model.pageIndex() == 1,
          "next loads the page after the last row", fileIdAt(model, 0));

    model.nextPage();
    check(model.rowCount() == kStreamed - 2 * kPage && fileIdAt(model, 0) == 1001 && !model.hasNext(),
          "last page is partial and ends the walk", model.rowCount());

    model.nextPage();
    check(facade.cursors == std::vector<uint64_t>{0, 500, 1000},
          "next past the end reads nothing", static_cast<long long>(facade.cursors.size()));

    model.prevPage();
    check(model.pageIndex() == 1 && fileIdAt(model, 0) == 501 && model.hasNext(),
          "previous returns to the page before", fileIdAt(model, 0));

    model.prevPage();
    check(model.pageIndex() == 0 && fileIdAt(model, 0) == 1 && !model.hasPrev(),
          "previous from the second page reaches the first", fileIdAt(model, 0));

    const size_t readsAtTop = facade.cursors.size();
    model.prevPage();
    check(facade.cursors.size() == readsAtTop, "previous at the top reads nothing", 0);
}

// Navigation is refused from inside a model reset, so a re-entrant call cannot
// duplicate rows or move the walk.
void reentrantNavigationFromModelResetIsRefused()
{
    FakeFacade facade;
    facade.ids = idRange(1, 1300);
    ResultsModel model;
    model.setPageReader(facade.reader());
    model.noteStreamed(1300);
    bool fired = false;
    QObject::connect(&model, &QAbstractItemModel::modelReset, &model, [&] {
        if (!fired) {
            fired = true;
            model.nextPage();
        }
    });
    model.reload();
    check(fired, "the reset slot ran", 0);
    check(facade.cursors == std::vector<uint64_t>{0}, "re-entrant next read nothing",
          static_cast<long long>(facade.cursors.size()));
    check(model.rowCount() == kPage && model.pageIndex() == 0, "the page is unchanged", model.rowCount());
    check(fileIdAt(model, 0) == 1 && fileIdAt(model, kPage - 1) == kPage,
          "no duplicate rows after re-entry", fileIdAt(model, kPage - 1));
}

// A page from a newer generation is discarded; the walk restarts at id 0.
void generationMismatchRestartsFromFirstPage()
{
    FakeFacade facade;
    facade.ids = idRange(1, 600);
    ResultsModel model;
    model.setPageReader(facade.reader());
    model.noteStreamed(600);
    model.reload();
    model.nextPage();
    check(model.pageIndex() == 1 && model.generation() == 0, "second page at generation 0", model.pageIndex());

    // The facade has reset while the walk sat on page 1.
    facade.generation = 1;
    facade.ids = idRange(1001, 1600);
    model.reload();
    check(model.generation() == 1, "model adopts the page generation", model.generation());
    check(model.pageIndex() == 0 && model.rowCount() == kPage,
          "the walk restarts on the first page", model.pageIndex());
    check(fileIdAt(model, 0) == 1001 && fileIdAt(model, kPage - 1) == 1500,
          "no id from the discarded generation survives", fileIdAt(model, 0));
    check(facade.cursors.size() >= 2 && facade.cursors[facade.cursors.size() - 1] == 0,
          "the restart reads from after_file_id 0", 0);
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

    model.reload();
    check(model.rowAt(0).value(QStringLiteral("fileId")).toULongLong() == 1 &&
              model.rowAt(0).value(QStringLiteral("name")).isValid() &&
              model.rowAt(model.rowCount()).isEmpty(),
          "rowAt returns loaded fields and nothing past the page", model.rowCount());
    model.clearResults();
    check(model.totalCount() == 0 && model.rowCount() == 0 && model.pageIndex() == 0,
          "clear resets count, rows and the walk", model.totalCount());
}

// A failing read is retried a bounded number of times and then surfaced. The
// page on screen stays put, and the next successful read clears the error.
void failedLoadKeepsPageAndRecovers()
{
    FakeFacade facade;
    facade.ids = idRange(1, 1300);
    ResultsModel model;
    model.setPageReader(facade.reader());
    model.noteStreamed(1300);
    model.reload();

    facade.failuresLeft = 100;
    model.nextPage();
    check(model.loadFailed(), "the failure is surfaced", 0);
    check(model.pageIndex() == 0 && model.rowCount() == kPage && fileIdAt(model, 0) == 1,
          "a failed next keeps the current page", model.pageIndex());
    check(facade.cursors.size() == 4, "three attempts, then stop",
          static_cast<long long>(facade.cursors.size()));

    facade.failuresLeft = 0;
    model.reload();
    check(!model.loadFailed() && model.rowCount() == kPage,
          "a successful read clears the error", model.rowCount());

    FakeFacade flaky;
    flaky.ids = idRange(1, 100);
    flaky.failuresLeft = 1;
    ResultsModel recovered;
    recovered.setPageReader(flaky.reader());
    recovered.noteStreamed(100);
    recovered.reload();
    check(flaky.cursors.size() == 2, "one transient failure is absorbed by a retry",
          static_cast<long long>(flaky.cursors.size()));
    check(recovered.rowCount() == 100 && !recovered.loadFailed(),
          "the retried page loads", recovered.rowCount());
}

// Selection spans pages and dies with its generation: a clear or a generation
// change drops every selected id.
void selectionSurvivesPagesAndDiesWithItsGeneration()
{
    FakeFacade facade;
    facade.ids = idRange(1, 1300);
    ResultsModel model;
    model.setPageReader(facade.reader());
    model.noteStreamed(1300);
    model.reload();
    model.toggleSelected(0);
    model.nextPage();
    model.toggleSelected(0);
    check(model.selectedCount() == 2, "selection spans pages", model.selectedCount());
    model.prevPage();
    check(model.data(model.index(0, 0), ResultsModel::SelectedRole).toBool(),
          "selected row shows as selected on its page", 0);
    const QVariantList rows = model.selectedRows();
    check(rows.size() == 2, "selected rows list every selection", static_cast<long long>(rows.size()));
    model.toggleSelected(0);
    check(model.selectedCount() == 1, "toggle removes a selection", model.selectedCount());

    facade.generation = 1;
    facade.ids = idRange(2001, 2100);
    model.reload();
    check(model.selectedCount() == 0, "a new generation drops the selection", model.selectedCount());

    model.setPageSelected(true);
    check(model.selectedCount() == 100, "select all selects the loaded page", model.selectedCount());
    model.clearResults();
    check(model.selectedCount() == 0, "clear drops the selection", model.selectedCount());
}

void extendedFiltersCategoryCountsAndBulkSelection()
{
    std::vector<bb_file_entry_ex> store(3);
    store[0].base.file_id = 10;
    std::snprintf(store[0].base.name, sizeof(store[0].base.name), "a.jpg");
    std::snprintf(store[0].category, sizeof(store[0].category), "Image");
    std::snprintf(store[0].source, sizeof(store[0].source), "carver_jpg");
    store[0].status = 0;
    store[0].confidence = 90;

    store[1].base.file_id = 20;
    std::snprintf(store[1].base.name, sizeof(store[1].base.name), "b.pdf");
    std::snprintf(store[1].category, sizeof(store[1].category), "Document");
    std::snprintf(store[1].source, sizeof(store[1].source), "ntfs_mft");
    store[1].status = 1;
    store[1].confidence = 85;

    store[2].base.file_id = 30;
    std::snprintf(store[2].base.name, sizeof(store[2].base.name), "c.jpg");
    std::snprintf(store[2].category, sizeof(store[2].category), "Image");
    std::snprintf(store[2].source, sizeof(store[2].source), "ntfs_mft");
    store[2].status = 0;
    store[2].confidence = 75;

    auto matches = [&](const bb_file_filter* f) {
        std::vector<bb_file_entry_ex> out;
        for (const auto& e : store) {
            if (f && f->category && f->category[0] != '\0' && std::strcmp(e.category, f->category) != 0)
                continue;
            if (f && f->status == BB_STATUS_RECONSTRUCTED && std::strncmp(e.source, "carver", 6) != 0)
                continue;
            out.push_back(e);
        }
        return out;
    };

    ResultsModel model;
    model.setExtendedReaders(
        [&](const bb_file_filter* f, uint32_t offset, uint32_t limit, bb_file_entry_ex* out,
            uint32_t* count, uint32_t* gen) {
            const auto rows = matches(f);
            uint32_t n = 0;
            for (size_t i = offset; i < rows.size() && n < limit; ++i) out[n++] = rows[i];
            *count = n;
            *gen = 0;
            return 0;
        },
        [&](const bb_file_filter* f, uint64_t* total, uint32_t* gen) {
            *total = matches(f).size();
            *gen = 0;
            return 0;
        },
        [](bb_category_counts* out, uint32_t* gen) {
            *out = {};
            out->total = 3;
            out->image = 2;
            out->document = 1;
            out->reconstructed_count = 1;
            *gen = 0;
            return 0;
        },
        [&](const bb_file_filter* f, uint64_t* out, uint32_t maxCount, uint32_t* count, uint32_t* gen) {
            const auto rows = matches(f);
            uint32_t n = 0;
            for (const auto& r : rows) {
                if (n >= maxCount) break;
                out[n++] = r.base.file_id;
            }
            *count = n;
            *gen = 0;
            return 0;
        });

    model.reload();
    check(model.filteredCount() == 3 && model.rowCount() == 3, "unfiltered ex load returns all 3", model.rowCount());
    check(model.categoryCounts().value(QStringLiteral("image")).toULongLong() == 2, "image count exposed", 0);

    model.setCategoryFilter(QStringLiteral("Image"));
    check(model.filteredCount() == 2 && model.rowCount() == 2, "category filter narrows to 2 images", model.rowCount());
    check(model.data(model.index(0, 0), ResultsModel::ReconstructedRole).toBool(), "reconstructed role set for carved", 0);

    model.selectAllMatching();
    check(model.selectedCount() == 2, "selectAllMatching selects filtered rows", model.selectedCount());
    model.clearSelection();
    check(model.selectedCount() == 0, "clearSelection empties selection", model.selectedCount());
}

void folderMultiSelectTracksTotalBytes()
{
    // Two folders, three files. /DCIM has 100+300 bytes, /Docs has 200.
    std::vector<bb_file_entry_ex> store(3);
    auto fill = [](bb_file_entry_ex& e, uint64_t id, const char* name, const char* path,
                   uint64_t size) {
        e = {};
        e.base.file_id = id;
        std::snprintf(e.base.name, sizeof(e.base.name), "%s", name);
        std::snprintf(e.base.path, sizeof(e.base.path), "%s", path);
        e.base.size_bytes = size;
    };
    fill(store[0], 10, "a.jpg", "/DCIM/a.jpg", 100);
    fill(store[1], 20, "b.pdf", "/Docs/b.pdf", 200);
    fill(store[2], 30, "c.jpg", "/DCIM/c.jpg", 300);

    auto matchesFolder = [&](const bb_file_filter* f) {
        std::vector<bb_file_entry_ex> out;
        for (const auto& e : store) {
            if (f && f->folder_prefix && f->folder_prefix[0] != '\0') {
                const std::string prefix = f->folder_prefix;
                if (std::string(e.base.path).compare(0, prefix.size(), prefix) != 0) continue;
            }
            out.push_back(e);
        }
        return out;
    };

    ResultsModel model;
    model.setExtendedReaders(
        [&](const bb_file_filter* f, uint32_t offset, uint32_t limit, bb_file_entry_ex* out,
            uint32_t* count, uint32_t* gen) {
            const auto rows = matchesFolder(f);
            uint32_t n = 0;
            for (size_t i = offset; i < rows.size() && n < limit; ++i) out[n++] = rows[i];
            *count = n;
            *gen = 0;
            return 0;
        },
        [&](const bb_file_filter* f, uint64_t* total, uint32_t* gen) {
            *total = matchesFolder(f).size();
            *gen = 0;
            return 0;
        },
        [](bb_category_counts* out, uint32_t* gen) {
            *out = {};
            out->total = 3;
            *gen = 0;
            return 0;
        },
        [&](const bb_file_filter* f, uint64_t* out, uint32_t maxCount, uint32_t* count, uint32_t* gen) {
            const auto rows = matchesFolder(f);
            uint32_t n = 0;
            for (const auto& r : rows) {
                if (n >= maxCount) break;
                out[n++] = r.base.file_id;
            }
            *count = n;
            *gen = 0;
            return 0;
        });
    model.setBytesReader(
        [&](const uint64_t* ids, uint32_t count, uint64_t* totalOut, uint32_t* gen) {
            uint64_t total = 0;
            for (uint32_t i = 0; i < count; ++i) {
                for (const auto& e : store) {
                    if (e.base.file_id == ids[i]) total += e.base.size_bytes;
                }
            }
            *totalOut = total;
            *gen = 0;
            return 0;
        });

    model.reload();
    check(model.selectedTotalBytes() == 0, "empty selection sums to zero", 0);

    model.selectFolder(QStringLiteral("/DCIM"), true);
    check(model.selectedCount() == 2, "selectFolder selects both DCIM files", model.selectedCount());
    check(model.selectedTotalBytes() == 400, "DCIM selection sums 100+300 bytes",
          static_cast<long long>(model.selectedTotalBytes()));

    model.selectFolder(QStringLiteral("/Docs"), true);
    check(model.selectedCount() == 3, "second folder adds to selection", model.selectedCount());
    check(model.selectedTotalBytes() == 600, "all folders sum 600 bytes",
          static_cast<long long>(model.selectedTotalBytes()));

    model.selectFolder(QStringLiteral("/DCIM"), false);
    check(model.selectedCount() == 1, "unchecking DCIM keeps Docs only", model.selectedCount());
    check(model.selectedTotalBytes() == 200, "Docs alone sums 200 bytes",
          static_cast<long long>(model.selectedTotalBytes()));

    // Selecting the same folder twice must not duplicate.
    model.selectFolder(QStringLiteral("/Docs"), true);
    check(model.selectedCount() == 1, "re-selecting same folder is idempotent", model.selectedCount());

    model.clearSelection();
    check(model.selectedTotalBytes() == 0, "clearSelection resets the byte total", 0);
}

} // namespace

int main()
{
    selectionSurvivesPagesAndDiesWithItsGeneration();
    extendedFiltersCategoryCountsAndBulkSelection();
    folderMultiSelectTracksTotalBytes();
    pageNavigationHoldsOnePage();
    reentrantNavigationFromModelResetIsRefused();
    generationMismatchRestartsFromFirstPage();
    totalCountTracksStreamedBatchesWithoutRowCopies();
    failedLoadKeepsPageAndRecovers();
    if (failures != 0) {
        return 1;
    }
    std::printf("RESULTS_PAGING_OK\n");
    return 0;
}
