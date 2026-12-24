#pragma once

#include <string>
#include <vector>
#include <cstdint>
#include <functional>
#include <mutex>

struct sqlite3;

namespace byteback {

struct FileRecord {
    // All numeric fields default-initialized: a default-constructed record
    // with indeterminate sizeBytes/status silently poisoned downstream
    // comparisons (found by the dedup hash+size test).
    int64_t id = 0;
    int64_t parentId = -1;
    // Self MFT record number. parentId is the parent directory's MFT.
    // -1 = unknown (carve / non-NTFS). Not derived from startSector ($DATA).
    int64_t mftRef = -1;
    std::string name;
    std::string extension;
    std::string path;
    uint64_t sizeBytes = 0;
    uint64_t startSector = 0;
    uint64_t endSector = 0;
    // CA-004/CA-005: byte offset of the file start inside the start sector.
    // 0 for sector-aligned records (NTFS/FAT runs); carve records carry the
    // real in-sector offset so recovery reads the exact header, not the floor.
    uint64_t startByteOffset = 0;
    // P0-6 content dedup: MD5 of the first 64 KB of payload (carve records
    // only — computed from the already-in-memory probe). Empty = unknown.
    std::string contentHash;
    // Transient: COUNT of files in this scan sharing (contentHash, sizeBytes).
    // 0/1 = unique or unhashed; >=2 = same-content group (records are not dropped).
    int contentGroupSize = 0;
    // CA-031 content-search snippet: context around the first content match,
    // filled by runContentSearch only (transient — never bound in
    // bindFileRecord, never persisted). snippetMatchStart/End are byte
    // offsets INTO snippet (post-sanitization; sanitization is 1:1 per byte
    // so the offsets survive it), -1 when the match cannot be highlighted
    // (e.g. FTS token match not re-locatable verbatim). Wire contract: the
    // renderer converts byte offsets to JS string indices once, in
    // highlight.ts byteOffsetToUnitIndex — do NOT convert at the bridge.
    std::string snippet;
    int snippetMatchStart = -1;
    int snippetMatchEnd = -1;

    struct DataRun {
        uint64_t startSector;
        uint64_t sectorCount;
        uint64_t byteCount = 0; // 0 = sectorCount * sectorSize (NTFS/FAT). ISO extents set exact.
        uint64_t byteOffset = 0; // optional per-run in-sector byte offset (for unaligned multi-fragment carves)
        // ZFS per-block compression id (3=lzjb, 4=lz4 per zio_compress); 0 elsewhere.
        // byteCount then means logical (decompressed) bytes while the on-disk
        // span stays sectorCount*sectorSize.
        uint8_t zfsCodec = 0;
        // btrfs extent compression id (1=zlib, 2=lzo, 3=zstd per btrfs uapi);
        // 0 elsewhere. Same byteCount/sectorCount contract as zfsCodec.
        uint8_t btrfsCompression = 0;
        // APFS FileVault2: j_file_extent_val_t.crypto_id — the XTS tweak of
        // the first 512-byte unit of this extent. 0 = not encrypted / no tweak
        // (APFS uses CRYPTO_SW_ID=4 as the metadata placeholder, never 0, for
        // encrypted extents). Decryption key is the reader's installed VEK.
        uint64_t apfsCryptoId = 0;
    };
    std::vector<DataRun> runs;
    std::vector<uint8_t> residentData; // NTFS resident $DATA bytes (no runs)
    bool compressed = false; // NTFS: $DATA has a compression unit (LZNT1)
    uint32_t compressionUnitBytes = 0; // NTFS CU size in bytes (0 = default 65536)
    uint64_t integrityChecksum = 0; // ReFS integrity stream CRC64-ECMA; 0 = not checked
    int status = 0;       // 0=deleted/unallocated, 1=in-use/allocated, 2=encrypted/other
    int confidence = 0;   // 0-100
    std::string category;  // "Image", "Document", "Video", etc.
    std::string source;    // "mft", "fat", "carve", "fragment"
    int64_t createdAt = 0;
    int64_t modifiedAt = 0;
    // 1B: emitted by the post-carve video reconstruction pass. reconstructJson
    // carries the frame index + codec profile needed to re-materialize the
    // synthetic moov at recovery time without rescanning the source.
    bool reconstructed = false;
    std::string reconstructJson;
};

// Logical payload of one run. skipBytes is startByteOffset on the first run.
inline uint64_t dataRunPayloadBytes(const FileRecord::DataRun& run, uint32_t sectorSize,
                                    uint64_t skipBytes = 0) {
    if (sectorSize == 0) sectorSize = 512;
    // Compressed blocks (zfs lzjb/lz4/gzip/zle, btrfs zlib/lzo/zstd):
    // byteCount is the logical inflated size and is deliberately LARGER than
    // the on-disk span, so the physical clamp below must never apply.
    // zfs codec ids 1=inherit and 2=off are never compressed on disk.
    const bool compressedCodec = run.btrfsCompression != 0 ||
        (run.zfsCodec != 0 && run.zfsCodec != 1 && run.zfsCodec != 2);
    if (compressedCodec && run.byteCount > 0)
        return run.byteCount;
    const uint64_t phys = run.sectorCount * static_cast<uint64_t>(sectorSize);
    if (skipBytes >= phys) return 0;
    uint64_t n = phys - skipBytes;
    if (run.byteCount > 0 && run.byteCount < n) return run.byteCount;
    return n;
}

// One point on the unified timeline: a file event observed in the USN
// journal (or, later, other artifact sources) with its decoded reason.
struct TimelineEvent {
    int64_t id;
    int64_t scanId;
    int64_t timestamp;      // Unix seconds
    std::string eventType;  // "create", "delete", "rename_old", "rename_new", ...
    std::string fileName;
    uint64_t mftRef;
    std::string source;     // "usn_journal", "mft", ...
};

struct ScanState {
    int64_t id;
    int driveIndex;
    std::string scanType;   // "quick", "deep", "full_carve", "carve_only"
    uint64_t totalSectors;
    uint64_t scannedSectors;
    int status;             // 0=Running, 1=Complete, 2=Stopped, 3=Failed, 4=Paused(resumable)
    int64_t startedAt;
    int64_t updatedAt;
    int64_t recoveredFiles = 0;
    int64_t partitionStartSector = -1;
    uint64_t partitionSizeSectors = 0;
    bool metadataComplete = false;
    uint64_t carveResumeSector = 0;
    // Windows "\\.\X:" when the scan bound a volume device (spanned extents).
    std::string volumePath;
    std::vector<int> evidenceDisks;
    bool contentUnread = false;
};

// Singleton forensic case metadata (E01 header + audit context).
struct CaseInfo {
    std::string caseNumber;
    std::string investigator;
    std::string agency;
    std::string notes;
    int64_t createdAt = 0;
    int64_t updatedAt = 0;
};

struct DedupHydrationRow {
    uint64_t startSector = 0;
    uint64_t endSector = 0;
    uint64_t startByteOffset = 0;
    uint64_t sizeBytes = 0;
    int confidence = 0;
    std::string source;
    std::string path;
    std::string name;
    std::string contentHash;
};

struct FileListFilter {
    int status = -1;          // -1 all, 0 deleted, 1 allocated
    std::string category;     // empty = all (Image, Document, ...)
    std::string query;        // empty = no name/path search
    std::string sourceLike;   // empty = all; e.g. "carver%"
    std::string sourceNotLike; // empty = all; e.g. "carver%" excludes carve from deleted view
    bool includeDuplicates = true;
    bool includeDiscovery = false;
    std::string orderBy;      // CA-030: whitelisted key ("confidence_desc", ...); empty = id
    uint64_t sizeMin = 0;     // P0-4: bytes; 0 = off
    uint64_t sizeMax = 0;     // bytes; 0 = off
    int64_t dateFrom = 0;     // unix seconds; 0 = off (modified_at, created_at fallback)
    int64_t dateTo = 0;       // unix seconds; 0 = off
    // FAZ 1.2 keyset pagination: sort-key value + id tiebreaker of the last
    // row of the previous page. cursorV carries the numeric keys
    // (confidence/size/date), cursorText the text keys (name/path). When
    // hasCursor holds AND orderBy is keyset-capable, getFiles replaces the
    // OFFSET term with the key predicate; any other combination silently
    // keeps offset paging (old renderer, id default, page jumps).
    bool hasCursor = false;
    int64_t cursorV = 0;
    std::string cursorText;
    int64_t cursorId = 0;
};

// Busy timeout for every scan-database connection: MetadataStore::open and the
// facade's read-only query connection share it so same-db overlap waits.
inline constexpr int kScanDbBusyTimeoutMs = 5000;

class MetadataStore {
public:
    MetadataStore();
    ~MetadataStore();

    bool open(const std::string& dbPath);
    void close();
    bool isOpen() const;
    /** SQLite synchronous 0–3; case DB opens at FULL. Used by WAL sync evaluation tests. */
    bool setSynchronousMode(int mode);

    // File records
    int64_t insertFile(int64_t scanId, const FileRecord& record);
    bool insertFilesBatch(int64_t scanId, const std::vector<FileRecord>& records);
    /** Row ids of files for scanId with id > afterId, ascending. AUTOINCREMENT
     *  makes id order identical to insertion order, so a batch inserted since
     *  afterId zips positionally onto the caller's buffered records. */
    std::vector<int64_t> getFileIdsAfter(int64_t scanId, int64_t afterId);
    int64_t getMaxFileId(int64_t scanId);
    // O(1)-RAM keyset streaming for bb_scan_resume DedupIndex hydration.
    // Never uses OFFSET and never reads runs_json or resident_blob.
    bool streamDedupHydration(int64_t scanId,
                              const std::function<void(const DedupHydrationRow&)>& onRow);
    std::vector<FileRecord> getFiles(int64_t scanId, int offset, int limit,
                                     const FileListFilter& filter = {});
    int64_t getFileCount(int64_t scanId, const FileListFilter& filter = {});
    // FAZ 1.3c: single-pass streaming CSV export (RFC4180 quoting, ';' delimiter,
    // UTF-8 BOM — byte-identical column semantics with the renderer's old
    // offset-walk export). `header` must carry exactly 10 localized column
    // labels (i18n lives in the renderer; native never hardcodes strings).
    // The destination path is dialog-arbitrated in the main process; native
    // treats it as trusted. rowsOut (optional) receives the data-row count.
    bool exportCsv(int64_t scanId, const std::string& destPath, const FileListFilter& filter,
                   const std::vector<std::string>& header,
                   const std::string& noFsDateLabel, const std::string& noDateLabel,
                   int64_t* rowsOut = nullptr, std::string* errOut = nullptr);

    // Scan state
    int64_t createScan(int driveIndex, const std::string& scanType, uint64_t totalSectors);
    bool setScanTotalSectors(int64_t scanId, uint64_t totalSectors);
    bool updateScanProgress(int64_t scanId, uint64_t scannedSectors);
    bool setScanPartition(int64_t scanId, int64_t partitionStartSector, uint64_t partitionSizeSectors);
    bool setScanVolumeBinding(int64_t scanId, const std::string& volumePath,
                              const std::vector<int>& evidenceDisks);
    /** Sticky: an unread content-search walk. FTS shortcut still hits; status stays 6. */
    bool setScanContentUnread(int64_t scanId);
    bool updateScanCheckpoint(int64_t scanId, bool metadataComplete, uint64_t carveResumeSector);
    bool setScanRunning(int64_t scanId);
    bool completeScan(int64_t scanId, int status);
    // Rescale confidence of deleted records whose runs overlap live runs.
    bool markOverlappedDeleted(int64_t scanId);
    // Previous process died with status=Running. Mark those rows paused so UI can resume.
    int64_t reclaimOrphanRunningScans();
    ScanState getScanState(int64_t scanId);

    struct ScanSummary {
        int64_t totalFiles = 0;
        int64_t deletedFiles = 0;
        int64_t imageFiles = 0;
        int64_t documentFiles = 0;
        int64_t videoFiles = 0;
        int64_t audioFiles = 0;
        int64_t archiveFiles = 0;
        int64_t carvedFiles = 0;
        int64_t timelineEvents = 0;
        int64_t usnCreates = 0;
        int64_t usnDeletes = 0;
        int64_t usnRenames = 0;
    };
    ScanSummary getScanSummary(int64_t scanId);
    std::vector<FileRecord> searchFiles(int64_t scanId, const std::string& query,
                                        int offset, int limit, bool useRegex,
                                        const std::string& categoryFilter = "",
                                        int statusFilter = -1);
    std::vector<FileRecord> searchFiles(int64_t scanId, const std::string& query,
                                        int offset, int limit, bool useRegex,
                                        const FileListFilter& filter);
    int64_t searchFilesCount(int64_t scanId, const std::string& query, bool useRegex,
                             const std::string& categoryFilter = "",
                             int statusFilter = -1);
    int64_t searchFilesCount(int64_t scanId, const std::string& query, bool useRegex,
                             const FileListFilter& filter);

    // Content FTS — full-file windows (chunked), indexed during content search.
    bool upsertContentSample(int64_t scanId, int64_t fileId, const std::string& text);
    bool replaceContentChunks(int64_t fileId, const std::vector<std::string>& chunks);
    /** Inserts chunks without deleting existing ones (batched indexing; call
     *  replaceContentChunks(fileId, {}) or a first replace to clear first). */
    bool appendContentChunks(int64_t fileId, const std::vector<std::string>& chunks);
    std::string getContentSample(int64_t fileId);
    int64_t getContentIndexCount(int64_t scanId);
    bool isContentIndexComplete(int64_t scanId);
    std::vector<int64_t> searchContentFts(int64_t scanId, const std::string& query,
                                          int offset, int limit);
    FileRecord getFileById(int64_t fileId, int64_t scanId = -1);

    // FAZ 2.6: write content_hash only when currently empty. Returns false if
    // skipped (already set, empty hash, missing row).
    bool trySetContentHash(int64_t fileId, const std::string& hash);
    // Hash files with empty content_hash from resident $DATA (and DiskReader
    // runs when reader != nullptr). Returns number of rows newly hashed.
    int hashEmptyContent(int64_t scanId, class DiskReader* reader);

    // CA-008: real session + recovery bookkeeping.
    int64_t getLatestScanId();
    /** Latest scan with status complete (1) or paused (4); -1 if none. */
    int64_t getLatestUsableScanId();
    bool clearAllScanData();
    // Drop one scan's file and timeline rows; the scan row stays.
    bool clearScanRecords(int64_t scanId);
    bool incrementRecovered(int64_t scanId);

    // Unified timeline (USN journal and other event sources)
    int64_t insertTimelineEvent(int64_t scanId, const TimelineEvent& event);
    // CA-036: batched insert — one transaction + one prepared statement for
    // the whole buffer. Order within the batch is preserved; returns false
    // only when nothing was persisted (caller must keep its buffer then).
    bool appendTimelineEventsBatch(int64_t scanId, const std::vector<TimelineEvent>& events);
    std::vector<TimelineEvent> getTimelineEvents(int64_t scanId, int offset, int limit,
                                                 const std::string& eventTypeFilter = "");
    int64_t getTimelineEventCount(int64_t scanId, const std::string& eventTypeFilter = "");

    CaseInfo getCaseInfo();
    bool setCaseInfo(const CaseInfo& info);

private:
    bool createTables();
    sqlite3* db_;
    mutable std::recursive_mutex mu_;
};

} // namespace byteback


