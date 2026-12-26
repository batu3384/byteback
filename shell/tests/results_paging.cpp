#include <QAbstractItemModel>
#include <QObject>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <string>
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

QVariantMap findTreeNode(const QVariantList& nodes, const QString& path)
{
    for (const QVariant& v : nodes) {
        const QVariantMap m = v.toMap();
        if (m.value(QStringLiteral("path")).toString() == path) {
            return m;
        }
    }
    return {};
}

void folderHierarchyDepthAggregationAndToggleExpanded()
{
    std::vector<bb_folder_entry> rawFolders(6);
    auto setFolder = [](bb_folder_entry& f, const char* path, uint64_t cnt, uint64_t bytes) {
        f = {};
        std::snprintf(f.path, sizeof(f.path), "%s", path);
        f.file_count = cnt;
        f.total_bytes = bytes;
    };
    setFolder(rawFolders[0], "/Users/Alice/Documents", 3, 300);
    setFolder(rawFolders[1], "/Users/Alice/Photos", 2, 500);
    setFolder(rawFolders[2], "\\Users\\Bob", 1, 100);
    setFolder(rawFolders[3], "/recovered_raw", 4, 400);
    setFolder(rawFolders[4], "/Orphans", 1, 50);
    setFolder(rawFolders[5], "/", 2, 80);

    ResultsModel model;
    int foldersSignalCount = 0;
    QObject::connect(&model, &ResultsModel::foldersChanged, &model, [&] {
        ++foldersSignalCount;
    });

    model.setExtendedReaders(
        [](const bb_file_filter*, uint32_t, uint32_t, bb_file_entry_ex*, uint32_t* count, uint32_t* gen) {
            *count = 0;
            *gen = 0;
            return 0;
        },
        [](const bb_file_filter*, uint64_t* total, uint32_t* gen) {
            *total = 0;
            *gen = 0;
            return 0;
        },
        [](bb_category_counts* out, uint32_t* gen) {
            *out = {};
            *gen = 0;
            return 0;
        },
        [](const bb_file_filter*, uint64_t*, uint32_t, uint32_t* count, uint32_t* gen) {
            *count = 0;
            *gen = 0;
            return 0;
        },
        [&](bb_folder_entry* out, uint32_t maxCount, uint32_t* count, uint32_t* gen) {
            const uint32_t n = static_cast<uint32_t>(std::min<size_t>(maxCount, rawFolders.size()));
            for (uint32_t i = 0; i < n; ++i) out[i] = rawFolders[i];
            *count = n;
            *gen = 0;
            return 0;
        });

    model.reload();
    check(model.folders().size() == 6, "legacy folders list preserves raw entries",
          static_cast<long long>(model.folders().size()));
    check(foldersSignalCount >= 1, "foldersChanged emitted on reload", foldersSignalCount);

    // Expand all nodes to verify full hierarchy depth and recursive aggregation.
    model.setAllFoldersExpanded(true);
    const QVariantList allNodes = model.folderTreeNodes();
    const QVariantMap users = findTreeNode(allNodes, QStringLiteral("/Users"));
    const QVariantMap alice = findTreeNode(allNodes, QStringLiteral("/Users/Alice"));
    const QVariantMap docs = findTreeNode(allNodes, QStringLiteral("/Users/Alice/Documents"));
    const QVariantMap photos = findTreeNode(allNodes, QStringLiteral("/Users/Alice/Photos"));
    const QVariantMap bob = findTreeNode(allNodes, QStringLiteral("/Users/Bob"));
    const QVariantMap raw = findTreeNode(allNodes, QStringLiteral("/recovered_raw"));
    const QVariantMap orphans = findTreeNode(allNodes, QStringLiteral("/Orphans"));
    const QVariantMap root = findTreeNode(allNodes, QStringLiteral("/"));

    check(!users.isEmpty() && users.value(QStringLiteral("depth")).toInt() == 0,
          "/Users is at depth 0", users.value(QStringLiteral("depth")).toInt());
    check(users.value(QStringLiteral("fileCount")).toULongLong() == 6 &&
              users.value(QStringLiteral("directCount")).toULongLong() == 0 &&
              users.value(QStringLiteral("hasChildren")).toBool() &&
              users.value(QStringLiteral("expanded")).toBool() &&
              !users.value(QStringLiteral("isVirtualRoot")).toBool(),
          "/Users aggregates 3+2+1=6 files with 0 direct",
          static_cast<long long>(users.value(QStringLiteral("fileCount")).toULongLong()));

    check(!alice.isEmpty() && alice.value(QStringLiteral("depth")).toInt() == 1 &&
              alice.value(QStringLiteral("fileCount")).toULongLong() == 5 &&
              alice.value(QStringLiteral("directCount")).toULongLong() == 0 &&
              alice.value(QStringLiteral("hasChildren")).toBool(),
          "/Users/Alice is depth 1 with aggregated 5 files",
          static_cast<long long>(alice.value(QStringLiteral("fileCount")).toULongLong()));

    check(!docs.isEmpty() && docs.value(QStringLiteral("depth")).toInt() == 2 &&
              docs.value(QStringLiteral("fileCount")).toULongLong() == 3 &&
              docs.value(QStringLiteral("directCount")).toULongLong() == 3 &&
              !docs.value(QStringLiteral("hasChildren")).toBool(),
          "/Users/Alice/Documents is depth 2 leaf with 3 direct files",
          docs.value(QStringLiteral("depth")).toInt());

    check(!photos.isEmpty() && photos.value(QStringLiteral("depth")).toInt() == 2 &&
              photos.value(QStringLiteral("fileCount")).toULongLong() == 2,
          "/Users/Alice/Photos is depth 2 leaf with 2 files",
          static_cast<long long>(photos.value(QStringLiteral("fileCount")).toULongLong()));

    check(!bob.isEmpty() && bob.value(QStringLiteral("depth")).toInt() == 1 &&
              bob.value(QStringLiteral("fileCount")).toULongLong() == 1,
          "backslash path \\Users\\Bob normalized under /Users at depth 1",
          bob.value(QStringLiteral("depth")).toInt());

    check(!raw.isEmpty() && raw.value(QStringLiteral("depth")).toInt() == 0 &&
              raw.value(QStringLiteral("isVirtualRoot")).toBool() &&
              raw.value(QStringLiteral("fileCount")).toULongLong() == 4,
          "/recovered_raw represented at depth 0 as virtual root",
          raw.value(QStringLiteral("depth")).toInt());

    check(!orphans.isEmpty() && orphans.value(QStringLiteral("depth")).toInt() == 0 &&
              orphans.value(QStringLiteral("isVirtualRoot")).toBool(),
          "/Orphans represented at depth 0 as virtual root", 0);

    check(!root.isEmpty() && root.value(QStringLiteral("depth")).toInt() == 0 &&
              root.value(QStringLiteral("fileCount")).toULongLong() == 2 &&
              !root.value(QStringLiteral("isVirtualRoot")).toBool(),
          "root / stays cleanly at depth 0 with 2 files",
          static_cast<long long>(root.value(QStringLiteral("fileCount")).toULongLong()));

    // Collapse /Users/Alice -> depth-2 children hide while /Users/Bob stays visible.
    const int beforeToggleSignals = foldersSignalCount;
    model.toggleFolderExpanded(QStringLiteral("/Users/Alice"));
    check(foldersSignalCount > beforeToggleSignals, "toggleFolderExpanded emits foldersChanged", 0);
    const QVariantList afterCollapseAlice = model.folderTreeNodes();
    check(findTreeNode(afterCollapseAlice, QStringLiteral("/Users/Alice/Documents")).isEmpty() &&
              findTreeNode(afterCollapseAlice, QStringLiteral("/Users/Alice/Photos")).isEmpty(),
          "collapsing /Users/Alice hides depth-2 children", 0);
    check(!findTreeNode(afterCollapseAlice, QStringLiteral("/Users/Alice")).isEmpty() &&
              !findTreeNode(afterCollapseAlice, QStringLiteral("/Users/Alice")).value(QStringLiteral("expanded")).toBool() &&
              !findTreeNode(afterCollapseAlice, QStringLiteral("/Users/Bob")).isEmpty(),
          "/Users/Alice stays visible as collapsed and sibling /Users/Bob remains visible", 0);

    // Collapse /Users -> /Users/Alice and /Users/Bob hide too.
    model.toggleFolderExpanded(QStringLiteral("/Users"));
    const QVariantList afterCollapseUsers = model.folderTreeNodes();
    check(findTreeNode(afterCollapseUsers, QStringLiteral("/Users/Alice")).isEmpty() &&
              findTreeNode(afterCollapseUsers, QStringLiteral("/Users/Bob")).isEmpty(),
          "collapsing /Users hides entire subtree", 0);
    check(afterCollapseUsers.size() == 4, "only 4 depth-0 roots remain visible",
          static_cast<long long>(afterCollapseUsers.size()));

    // Re-expand /Users -> depth-1 children reappear, /Users/Alice stays collapsed.
    model.toggleFolderExpanded(QStringLiteral("/Users"));
    const QVariantList afterReexpandUsers = model.folderTreeNodes();
    check(!findTreeNode(afterReexpandUsers, QStringLiteral("/Users/Alice")).isEmpty() &&
              findTreeNode(afterReexpandUsers, QStringLiteral("/Users/Alice/Documents")).isEmpty(),
          "re-expanding /Users restores depth-1 while preserving /Users/Alice collapsed state", 0);

    // Re-expand /Users/Alice -> depth-2 children reappear.
    model.toggleFolderExpanded(QStringLiteral("/Users/Alice"));
    const QVariantList afterReexpandAlice = model.folderTreeNodes();
    check(!findTreeNode(afterReexpandAlice, QStringLiteral("/Users/Alice/Documents")).isEmpty() &&
              !findTreeNode(afterReexpandAlice, QStringLiteral("/Users/Alice/Photos")).isEmpty(),
          "re-expanding /Users/Alice shows depth-2 children again", 0);

    // Toggling a leaf or unknown folder is a safe no-op.
    const int beforeNoop = foldersSignalCount;
    model.toggleFolderExpanded(QStringLiteral("/Users/Alice/Documents"));
    model.toggleFolderExpanded(QStringLiteral("/DoesNotExist"));
    check(foldersSignalCount == beforeNoop, "toggling leaf or unknown folder is a no-op", 0);

    model.setAllFoldersExpanded(false);
    check(model.folderTreeNodes().size() == 4, "setAllFoldersExpanded(false) leaves only depth-0 roots",
          static_cast<long long>(model.folderTreeNodes().size()));
}

void folderTriStateSelectionAndClearSelection()
{
    std::vector<bb_file_entry_ex> store(3);
    auto fillFile = [](bb_file_entry_ex& e, uint64_t id, const char* name, const char* path) {
        e = {};
        e.base.file_id = id;
        std::snprintf(e.base.name, sizeof(e.base.name), "%s", name);
        std::snprintf(e.base.path, sizeof(e.base.path), "%s", path);
        e.base.size_bytes = 128;
    };
    fillFile(store[0], 10, "a.pdf", "/Users/Alice/Docs/a.pdf");
    fillFile(store[1], 20, "b.pdf", "/Users/Alice/Docs/b.pdf");
    fillFile(store[2], 30, "c.jpg", "/Users/Alice/Pics/c.jpg");

    std::vector<bb_folder_entry> rawFolders(2);
    rawFolders[0] = {};
    std::snprintf(rawFolders[0].path, sizeof(rawFolders[0].path), "/Users/Alice/Docs");
    rawFolders[0].file_count = 2;
    rawFolders[0].total_bytes = 256;
    rawFolders[1] = {};
    std::snprintf(rawFolders[1].path, sizeof(rawFolders[1].path), "/Users/Alice/Pics");
    rawFolders[1].file_count = 1;
    rawFolders[1].total_bytes = 128;

    auto matches = [&](const bb_file_filter* f) {
        std::vector<bb_file_entry_ex> out;
        for (const auto& e : store) {
            if (f && f->folder_prefix && f->folder_prefix[0] != '\0') {
                const std::string pfx = f->folder_prefix;
                if (std::string(e.base.path).compare(0, pfx.size(), pfx) != 0) continue;
            }
            out.push_back(e);
        }
        return out;
    };

    ResultsModel model;
    int foldersSignals = 0;
    QObject::connect(&model, &ResultsModel::foldersChanged, &model, [&] { ++foldersSignals; });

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
        },
        [&](bb_folder_entry* out, uint32_t maxCount, uint32_t* count, uint32_t* gen) {
            const uint32_t n = static_cast<uint32_t>(std::min<size_t>(maxCount, rawFolders.size()));
            for (uint32_t i = 0; i < n; ++i) out[i] = rawFolders[i];
            *count = n;
            *gen = 0;
            return 0;
        });

    model.reload();
    model.setAllFoldersExpanded(true);

    // None selected -> checkState 0 everywhere.
    check(model.folderCheckState(QStringLiteral("/Users/Alice/Docs")) == 0 &&
              model.folderCheckState(QStringLiteral("/Users/Alice/Pics")) == 0 &&
              model.folderCheckState(QStringLiteral("/Users/Alice")) == 0 &&
              model.folderCheckState(QStringLiteral("/Users")) == 0,
          "initial folderCheckState is 0 for all folders",
          model.folderCheckState(QStringLiteral("/Users")));
    check(model.folderCheckState(QStringLiteral("/Unknown")) == 0,
          "unknown folder returns checkState 0", 0);

    // Select 1 of 2 files in /Users/Alice/Docs -> partial (1) on Docs, Alice, Users; 0 on Pics.
    const int sigBeforePartial = foldersSignals;
    model.toggleSelected(0);
    check(foldersSignals > sigBeforePartial, "selection change affecting checkState emits foldersChanged", 0);
    check(model.folderCheckState(QStringLiteral("/Users/Alice/Docs")) == 1,
          "one of two files selected yields partial state 1",
          model.folderCheckState(QStringLiteral("/Users/Alice/Docs")));
    check(model.folderCheckState(QStringLiteral("/Users/Alice")) == 1 &&
              model.folderCheckState(QStringLiteral("/Users")) == 1,
          "ancestors reflect partial state 1",
          model.folderCheckState(QStringLiteral("/Users")));
    check(model.folderCheckState(QStringLiteral("/Users/Alice/Pics")) == 0,
          "unselected sibling folder remains 0",
          model.folderCheckState(QStringLiteral("/Users/Alice/Pics")));
    check(findTreeNode(model.folderTreeNodes(), QStringLiteral("/Users/Alice/Docs"))
                  .value(QStringLiteral("checkState")).toInt() == 1,
          "folderTreeNodes exposes checkState 1 for partial folder", 0);

    // Select 2nd file in /Users/Alice/Docs -> Docs becomes 2, ancestors remain 1.
    model.toggleSelected(1);
    check(model.folderCheckState(QStringLiteral("/Users/Alice/Docs")) == 2,
          "all files in Docs selected yields checkState 2",
          model.folderCheckState(QStringLiteral("/Users/Alice/Docs")));
    check(model.folderCheckState(QStringLiteral("/Users/Alice")) == 1 &&
              model.folderCheckState(QStringLiteral("/Users")) == 1,
          "parent stays partial while Pics is unselected",
          model.folderCheckState(QStringLiteral("/Users/Alice")));

    // Select file in /Users/Alice/Pics -> entire subtree becomes 2.
    model.toggleSelected(2);
    check(model.folderCheckState(QStringLiteral("/Users/Alice/Pics")) == 2 &&
              model.folderCheckState(QStringLiteral("/Users/Alice")) == 2 &&
              model.folderCheckState(QStringLiteral("/Users")) == 2,
          "all files in subtree selected yields checkState 2 up to root",
          model.folderCheckState(QStringLiteral("/Users")));

    // Clear selection -> all folders reset to 0 and emit foldersChanged.
    const int sigBeforeClear = foldersSignals;
    model.clearSelection();
    check(foldersSignals > sigBeforeClear, "clearSelection emits foldersChanged when resetting states", 0);
    check(model.folderCheckState(QStringLiteral("/Users/Alice/Docs")) == 0 &&
              model.folderCheckState(QStringLiteral("/Users/Alice/Pics")) == 0 &&
              model.folderCheckState(QStringLiteral("/Users/Alice")) == 0 &&
              model.folderCheckState(QStringLiteral("/Users")) == 0,
          "clearSelection resets every folderCheckState to 0",
          model.folderCheckState(QStringLiteral("/Users")));

    // selectFolder updates tri-state cleanly as well.
    model.selectFolder(QStringLiteral("/Users/Alice/Docs"), true);
    check(model.folderCheckState(QStringLiteral("/Users/Alice/Docs")) == 2 &&
              model.folderCheckState(QStringLiteral("/Users/Alice")) == 1,
          "selectFolder sets leaf to 2 and ancestor to 1",
          model.folderCheckState(QStringLiteral("/Users/Alice")));
    model.selectFolder(QStringLiteral("/Users/Alice/Docs"), false);
    check(model.folderCheckState(QStringLiteral("/Users/Alice/Docs")) == 0 &&
              model.folderCheckState(QStringLiteral("/Users/Alice")) == 0,
          "deselecting folder resets leaf and ancestor to 0", 0);
}

void filterAwareSelectFolderPassesActiveFilters()
{
    std::vector<bb_file_entry_ex> store(4);
    auto fillFile = [](bb_file_entry_ex& e, uint64_t id, const char* name, const char* path,
                       const char* cat, const char* ext, int status, uint64_t size) {
        e = {};
        e.base.file_id = id;
        std::snprintf(e.base.name, sizeof(e.base.name), "%s", name);
        std::snprintf(e.base.path, sizeof(e.base.path), "%s", path);
        std::snprintf(e.category, sizeof(e.category), "%s", cat);
        std::snprintf(e.extension, sizeof(e.extension), "%s", ext);
        e.status = status;
        e.base.size_bytes = size;
    };
    fillFile(store[0], 1, "a.jpg", "/Work/a.jpg", "Image", "jpg", 0, 500);
    fillFile(store[1], 2, "b.png", "/Work/b.png", "Image", "png", 1, 1500);
    fillFile(store[2], 3, "c.pdf", "/Work/c.pdf", "Document", "pdf", 0, 2500);
    fillFile(store[3], 4, "d.jpg", "/Work/d.jpg", "Image", "jpg", 0, 3500);

    struct CapturedFilter {
        bool called = false;
        int status = -999;
        int includeDuplicates = -1;
        std::string category;
        std::string query;
        std::string folderPrefix;
        std::string extensions;
        uint64_t sizeMin = 0;
        uint64_t sizeMax = 0;
        int64_t dateFrom = 0;
        int64_t dateTo = 0;
    } captured;

    int folderReaderCalls = 0;
    int categoryReaderCalls = 0;

    auto matches = [&](const bb_file_filter* f) {
        std::vector<bb_file_entry_ex> out;
        for (const auto& e : store) {
            if (f && f->folder_prefix && f->folder_prefix[0] != '\0') {
                const std::string pfx = f->folder_prefix;
                if (std::string(e.base.path).compare(0, pfx.size(), pfx) != 0) continue;
            }
            if (f && f->category && f->category[0] != '\0' && std::strcmp(e.category, f->category) != 0)
                continue;
            if (f && f->status != BB_STATUS_ALL && e.status != f->status)
                continue;
            if (f && f->extensions && f->extensions[0] != '\0' && std::strcmp(e.extension, f->extensions) != 0)
                continue;
            if (f && f->size_min > 0 && e.base.size_bytes < f->size_min)
                continue;
            if (f && f->size_max > 0 && e.base.size_bytes > f->size_max)
                continue;
            if (f && f->query && f->query[0] != '\0' &&
                std::string(e.base.name).find(f->query) == std::string::npos)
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
        [&](bb_category_counts* out, uint32_t* gen) {
            ++categoryReaderCalls;
            *out = {};
            out->total = 4;
            out->image = 3;
            out->document = 1;
            *gen = 0;
            return 0;
        },
        [&](const bb_file_filter* f, uint64_t* out, uint32_t maxCount, uint32_t* count, uint32_t* gen) {
            captured.called = true;
            captured.status = f ? f->status : -999;
            captured.includeDuplicates = f ? f->include_duplicates : -1;
            captured.category = (f && f->category) ? f->category : "";
            captured.query = (f && f->query) ? f->query : "";
            captured.folderPrefix = (f && f->folder_prefix) ? f->folder_prefix : "";
            captured.extensions = (f && f->extensions) ? f->extensions : "";
            captured.sizeMin = f ? f->size_min : 0;
            captured.sizeMax = f ? f->size_max : 0;
            captured.dateFrom = f ? f->date_from : 0;
            captured.dateTo = f ? f->date_to : 0;

            const auto rows = matches(f);
            uint32_t n = 0;
            for (const auto& r : rows) {
                if (n >= maxCount) break;
                out[n++] = r.base.file_id;
            }
            *count = n;
            *gen = 0;
            return 0;
        },
        [&](bb_folder_entry* out, uint32_t maxCount, uint32_t* count, uint32_t* gen) {
            ++folderReaderCalls;
            if (maxCount == 0) {
                *count = 0;
                *gen = 0;
                return 0;
            }
            out[0] = {};
            std::snprintf(out[0].path, sizeof(out[0].path), "/Work");
            out[0].file_count = 4;
            out[0].total_bytes = 8000;
            *count = 1;
            *gen = 0;
            return 0;
        });

    model.noteStreamed(4);
    model.reload();
    check(!model.liveRefreshBusy(), "liveRefreshBusy is false at rest", 0);

    // Throttled refreshLive skips redundant folder + category refreshes when unchanged.
    const int folderCallsAfterReload = folderReaderCalls;
    const int catCallsAfterReload = categoryReaderCalls;
    model.refreshLive();
    check(!model.liveRefreshBusy(), "liveRefreshBusy returns false after refreshLive", 0);
    check(folderReaderCalls == folderCallsAfterReload && categoryReaderCalls == catCallsAfterReload,
          "refreshLive skips redundant folder/category queries when nothing changed",
          folderReaderCalls - folderCallsAfterReload);

    // Set active filters before calling selectFolder.
    model.setCategoryFilter(QStringLiteral("Image"));
    model.setStatusFilter(BB_STATUS_DELETED);
    model.setExtensionFilter(QStringLiteral("jpg"));
    model.setSearchQuery(QStringLiteral("d"));
    model.setSizeMin(1000);
    model.setSizeMax(5000);
    model.setDateFrom(100);
    model.setDateTo(9999);
    model.setIncludeDuplicates(true);

    model.selectFolder(QStringLiteral("/Work"), true);
    check(captured.called, "selectFolder queried idReader", 0);
    check(captured.folderPrefix == "/Work", "selectFolder passed folder_prefix", 0);
    check(captured.category == "Image", "selectFolder passed active category filter", 0);
    check(captured.status == BB_STATUS_DELETED, "selectFolder passed active status filter", captured.status);
    check(captured.extensions == "jpg", "selectFolder passed active extension filter", 0);
    check(captured.query == "d", "selectFolder passed active search query", 0);
    check(captured.sizeMin == 1000 && captured.sizeMax == 5000, "selectFolder passed size range", 0);
    check(captured.dateFrom == 100 && captured.dateTo == 9999, "selectFolder passed date range", 0);
    check(captured.includeDuplicates == 1, "selectFolder passed includeDuplicates", captured.includeDuplicates);
    check(model.selectedCount() == 1 && model.selectedIds().value(0) == 4,
          "selectFolder selected only the 1 file matching active filters", model.selectedCount());
    check(model.folderCheckState(QStringLiteral("/Work")) == 1,
          "filtered partial selection marks /Work as partially checked (1)",
          model.folderCheckState(QStringLiteral("/Work")));
}

} // namespace

int main()
{
    selectionSurvivesPagesAndDiesWithItsGeneration();
    extendedFiltersCategoryCountsAndBulkSelection();
    folderMultiSelectTracksTotalBytes();
    folderHierarchyDepthAggregationAndToggleExpanded();
    folderTriStateSelectionAndClearSelection();
    filterAwareSelectFolderPassesActiveFilters();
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
