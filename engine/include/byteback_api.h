#ifndef BYTEBACK_API_H
#define BYTEBACK_API_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Byteback public C facade.
 *
 * Threading contract: callbacks fire on engine worker threads, not on the
 * caller's thread. bb_scan_destroy joins the engine workers and returns only
 * when no callbacks are in flight.
 *
 * Ownership contract: the user pointer passed to callbacks remains
 * caller-owned. The engine copies scan options, paths, and callback payload
 * data that it needs to retain.
 *
 * String contract: all strings are UTF-8 and NUL-terminated. Fixed-size char
 * arrays are always NUL-terminated; overlong input is truncated, never
 * unterminated.
 *
 * Reentrancy contract: no bb_* function may be called from inside a callback
 * for the same session. In particular bb_scan_destroy called from a callback
 * of that session is a self-join deadlock.
 */

// opaque handles
typedef struct bb_scan_session bb_scan_session;

// drive enumeration
typedef struct {
  char id[256];        // engine id for this enumeration; positional on Windows,
                       // not durable media identity (\\\\.\\PhysicalDriveN or posix path)
  char label[256];     // friendly name
  uint64_t size_bytes;
  int    is_removable; // 0/1
  int    is_system;    // 0/1
  int    is_ssd;       // 1 SSD, 0 HDD, -1 unknown (unknown is not HDD; treat as SSD)
} bb_drive_info;
typedef void (*bb_drive_cb)(const bb_drive_info* drive, void* user);

/*
 * Enumerate drives through cb.
 * cb fires on an engine worker thread; user is caller-owned and passed through
 * unchanged. Returns the drive count or a negative error.
 */
int bb_list_drives(bb_drive_cb cb, void* user);

/*
 * Enumerate discovered mobile backups (local iTunes/Apple Devices iOS backups
 * as "iosbackup:<dir>"), connected Android MTP/ADB devices ("android-mtp:..." /
 * "android-adb:..."), and network/iSCSI targets. Uses the same bb_drive_info
 * structure and worker-thread callback contract as bb_list_drives.
 */
int bb_list_mobile_sources(bb_drive_cb cb, void* user); // returns count or negative error

/*
 * Probe a byteback-agent on the LAN: verifies the pairing token against the
 * agent's TLS-PSK handshake and lists its drives through cb (same callback
 * shape as bb_list_drives; is_removable/is_system are 0, is_ssd comes from
 * the agent). On success the token is also registered in process memory so a
 * scan whose source_id is "remote://host:port/diskN" can authenticate. The
 * token is NEVER persisted — resuming a remote scan after an application
 * restart requires probing again with the agent's current token.
 * Returns the drive count, 0 when the agent has none, or a negative error.
 */
int bb_remote_probe(const char* host, int port, const char* pairing_token,
                    bb_drive_cb cb, void* user);

// scan lifecycle
/* Unlock kinds for bb_scan_options.unlock_kind. */
typedef enum {
  BB_UNLOCK_NONE               = 0, // source is not encrypted (or is read as is)
  BB_UNLOCK_BITLOCKER_PASSWORD = 1, // BitLocker user password
  BB_UNLOCK_BITLOCKER_RECOVERY = 2, // BitLocker 48-digit recovery key
  BB_UNLOCK_LUKS1              = 3, // LUKS1 passphrase, for a container at the start of the source
  BB_UNLOCK_FILEVAULT2_PASSWORD = 4, // FileVault2 user password or personal recovery key
  BB_UNLOCK_LUKS2              = 5, // LUKS2 passphrase, for a container at the start of the source
  BB_UNLOCK_VERACRYPT          = 6, // VeraCrypt password (explicit kind; no reliable magic exists)
  BB_UNLOCK_BITLOCKER_BEK      = 7, // BitLocker external startup key (.BEK file path)
  BB_UNLOCK_BITLOCKER_CLEARKEY = 8, // BitLocker suspended / clear-key protector (no secret required)
  BB_UNLOCK_IOS_BACKUP         = 9, // Encrypted iOS iTunes/Finder backup password (BackupKeyBag)
  BB_UNLOCK_ZFS_NATIVE         = 10, // OpenZFS native AES-GCM/CCM dataset passphrase or hex key
  BB_UNLOCK_ECRYPTFS           = 11, // Linux eCryptFS mount passphrase or hex FEKEK
  BB_UNLOCK_WD_BRIDGE          = 12  // Western Digital hardware bridge password or hex DEK
} bb_unlock_kind;

typedef struct {
  const char* source_id;     // drive id or image path
  int         deep;          // 0 = quick (metadata), 1 = deep (metadata + unallocated carve)
  const char* db_path;       // scan database path
  int         unlock_kind;   // bb_unlock_kind; BB_UNLOCK_NONE for a plain source
  const char* unlock_secret; // password or key for unlock_kind; NULL when none
} bb_scan_options;

typedef struct {
  uint64_t bytes_scanned, bytes_total;
  uint32_t files_found;
} bb_scan_progress;
typedef void (*bb_progress_cb)(const bb_scan_progress*, void* user);

typedef struct {
  uint64_t file_id;         // stable scan-row identity for bb_recover_files.
                            // Valid only within the current results generation:
                            // BB_SCAN_EVENT_RESET invalidates every id streamed
                            // before it. Never reused inside one generation.
  char     path[1024];
  char     name[256];
  uint64_t size_bytes;
  int      confidence_tier; // 0=poor 1=fair 2=good (mapping decided in impl from existing numeric confidence)
  uint32_t type_tag;        // stable type hash: FNV-1a of a normalized
                            // "ext:<lowercased-extension>" key ("cat:<category>"
                            // for extension-less records). NOT an engine
                            // object id — no such id exists; the tag is only
                            // for grouping/sorting and is collision-prone like
                            // any 32-bit hash. Stable across scan sessions.
} bb_file_entry;
typedef void (*bb_result_cb)(const bb_file_entry* batch, uint32_t count, void* user);

/*
 * Scan lifecycle events. All fire on the scan worker thread, EXCEPT the one
 * documented exception: BB_SCAN_EVENT_STOPPED may fire synchronously inside
 * bb_scan_cancel when cancelling an already-paused scan. That exception is
 * serialized after the PAUSED emission; lifecycle events for one scan leg do
 * not overlap, and no non-terminal event is emitted after a terminal event.
 * The error string is engine-owned for the duration of the callback and is
 * empty unless kind is BB_SCAN_EVENT_FAILED.
 */
typedef enum {
  BB_SCAN_EVENT_COMPLETED = 1, // terminal: scan finished all phases; every
                               // result batch has already been delivered
  BB_SCAN_EVENT_STOPPED  = 2,  // terminal: cancelled by the consumer
  BB_SCAN_EVENT_FAILED   = 3,  // terminal: scan failed; error carries detail
                               // when known
  BB_SCAN_EVENT_PAUSED   = 4,  // checkpoint-stopped, resumable — NOT terminal
  BB_SCAN_EVENT_RESET    = 5,  // results generation reset: a resumed scan is
                               // re-walking metadata; drop every entry and
                               // file id streamed so far — everything is
                               // re-streamed with new identities
} bb_scan_event_kind;
typedef void (*bb_scan_event_cb)(bb_scan_event_kind kind, const char* error, void* user);

/*
 * Create a scan session.
 * The engine copies the option strings it needs; opts itself remains
 * caller-owned. For an encrypted source, unlock_kind and unlock_secret say how
 * to unlock it. The unlock happens in bb_scan_start, and the secret is dropped
 * once the source is unlocked.
 */
bb_scan_session* bb_scan_create(const bb_scan_options* opts);

typedef struct {
  bb_scan_options base;
  int64_t         partition_start_sector; // -1 = whole source, >= 0 = start sector (512B)
  uint64_t        partition_size_sectors; // 0 = until end of source
} bb_scan_options_ex;

/* Create a scan session scoped to an optional partition range. */
bb_scan_session* bb_scan_create_ex(const bb_scan_options_ex* opts);

/*
 * Open an existing scan database for browsing, recovery, or resuming a paused
 * or interrupted deep scan. Never creates a missing database file.
 * Sets *out_resumable (when non-NULL) to 1 if bb_scan_resume can continue it.
 */
bb_scan_session* bb_scan_open(const char* source_id, const char* db_path,
                              bb_progress_cb prog, bb_result_cb res,
                              bb_scan_event_cb events, void* user,
                              int* out_resumable);

/*
 * Extended session open: reclaims crash-orphaned scans, returns real progress
 * ratio [0..1] in *out_progress (when non-NULL), and accepts optional unlock
 * credentials for encrypted sources.
 */
bb_scan_session* bb_scan_open_ex(const char* source_id, const char* db_path,
                                 int unlock_kind, const char* unlock_secret,
                                 bb_progress_cb prog, bb_result_cb res,
                                 bb_scan_event_cb events, void* user,
                                 int* out_resumable, double* out_progress);

/*
 * Start a scan session.
 * prog, res and events fire on engine worker threads; user is caller-owned
 * and passed through unchanged. Callback payload storage is owned by the
 * engine for the duration of each callback.
 *
 * Progress is NOT the terminal signal: bytes_scanned can reach bytes_total
 * before the final result batches are delivered. The terminal signal is the
 * BB_SCAN_EVENT_COMPLETED/STOPPED/FAILED event, which always fires after the
 * last result batch. consumers must gate end-of-scan behavior on the event,
 * never on progress.
 */
int  bb_scan_start(bb_scan_session*, bb_progress_cb prog, bb_result_cb res,
                   bb_scan_event_cb events, void* user);

/*
 * Request scan cancellation.
 * Worker-thread callbacks already in flight may complete, and bb_scan_destroy
 * blocks until none remain in flight.
 */
int  bb_scan_cancel(bb_scan_session*);

/*
 * Request scan pause.
 * Pause uses checkpoint-stop semantics per spec: workers stop only at a
 * checkpoint, callbacks may already be in flight, and bb_scan_destroy joins
 * all workers before returning.
 */
int  bb_scan_pause(bb_scan_session*);   // checkpoint-stop semantics per spec

/*
 * Resume a paused scan session.
 * Callbacks fire on engine worker threads; their user pointer remains
 * caller-owned. bb_scan_destroy blocks until no callbacks are in flight.
 *
 * Resume is valid only from a genuinely paused deep scan. A quick scan can
 * checkpoint-stop into the paused state, but it has no carve checkpoint and
 * resume rejects it; start a new scan instead. Lifecycle control calls
 * (start/pause/cancel/resume) are internally serialized end-to-end
 * against one another and validated against the scan worker's state
 * transitions. A cancel racing a resume therefore linearizes either before
 * the resume operation — the resume then fails and the cancelled scan stays
 * terminated — or after it, in which case the cancel applies to the resumed
 * leg. Concurrent resumes linearize to at most one winner; a losing resume
 * cannot join or stop the winner's leg. A scan closed by cancellation is
 * never resurrected, and no non-terminal lifecycle event ever follows the
 * terminal one even under concurrent control calls from independent threads.
 * Physical-drive ids are positional: resume fails closed when the media now
 * behind that id cannot be verified as the media bound at scan start.
 */
int  bb_scan_resume(bb_scan_session*);

/*
 * Destroy a scan session.
 * Blocks until engine worker threads are joined and no callbacks are in
 * flight. After return, the engine no longer uses the caller-owned user
 * pointer supplied with those callbacks.
 * The session pointer is invalid the moment this call is entered. Calling
 * bb_scan_destroy twice on the same session — or any other bb_* call on a
 * session after it was destroyed — is undefined behavior.
 */
void bb_scan_destroy(bb_scan_session*); // blocks until no callbacks in flight

// recovery
typedef enum {
  BB_RECOVER_OK             = 0, // file recovered (or hash-validated copy)
  BB_RECOVER_SOURCE_GONE    = 1, // the record's data can no longer be read:
                                 // deleted-content reuse, dead source — the
                                 // file is NOT in dest_dir (or is a
                                 // documented zero-filled stub)
  BB_RECOVER_WRITE_FAILED   = 2, // destination write failed mid-file
  BB_RECOVER_ABORTED        = 3, // batch stopped before or during this file
  BB_RECOVER_SKIPPED        = 4  // existing destination file left untouched (BB_CONFLICT_SKIP)
} bb_recover_status;

typedef enum {
  BB_CONFLICT_RENAME    = 0, // append _1, _2, ... when target file exists
  BB_CONFLICT_SKIP      = 1, // leave existing file untouched and emit BB_RECOVER_SKIPPED
  BB_CONFLICT_OVERWRITE = 2  // replace existing regular file at the target path
} bb_conflict_policy;

typedef struct {
  int preserve_structure; // 0 = flat in dest_dir, 1 = recreate sanitized relative directories
  int conflict_policy;    // bb_conflict_policy
  // 0 = bit-for-bit forensic output (default): recovered bytes are never
  // rewritten. Non-zero = opt in to best-effort media repair: truncated or
  // stripped JPEG/PNG (and damaged PDF/ZIP containers) may produce an
  // additional "_repaired" sidecar file next to the output; the primary
  // output is untouched either way and bb_recover_result.repaired flags it.
  int repair_corrupted_media;
} bb_recover_options;

/*
 * Per-file recovery outcome. file_id echoes the requested id. path is the
 * absolute path of the output file in the canonical destination when status
 * is BB_RECOVER_OK, engine-owned for the duration of the callback; empty
 * otherwise. error carries detail when known; empty when not.
 */
typedef struct {
  uint64_t         file_id;
  bb_recover_status status;
  char             path[1024];
  char             error[256];
  // Non-zero when recovery produced a "_repaired" sidecar beside path
  // (only possible when repair_corrupted_media was opted in). The primary
  // output at path always keeps the recovered bytes untouched.
  int              repaired;
} bb_recover_result;
typedef void (*bb_recover_result_cb)(const bb_recover_result* result, void* user);
typedef void (*bb_recover_progress_cb)(uint32_t done, uint32_t total, void* user);

/*
 * Recover files into dest_dir, selected by the stable file_id values
 * streamed in bb_file_entry. Ids are generation-scoped: an id streamed
 * before a BB_SCAN_EVENT_RESET is invalid and fails this call with
 * "not in scan results". The engine copies ids and dest_dir as needed;
 * user is caller-owned. result_cb fires once per file in request order with
 * that file's outcome — including per-file failure, which no longer hides
 * inside progress — and progress_cb counts PROCESSED files. Both fire on an
 * engine worker thread, and bb_scan_destroy blocks until no callbacks are
 * in flight. Either callback may be null.
 *
 * Destination policy, validated synchronously before this call returns:
 * dest_dir must already exist as a directory (recovery never silently
 * creates a directory tree), must be writable, must not resolve into a
 * system or persistence location (system root, Program Files, startup
 * folders — evaluated after full canonicalization, so junctions, symlinks,
 * 8.3 aliases and "\\?\" wrapping cannot disguise the target), must not be
 * a network share, and must not sit on the physical disk being scanned.
 * The evidence-disk comparison resolves volume identity through the volume
 * GUID path, so folder-mounted letterless volumes cannot evade it, and it
 * FAILS CLOSED: when the destination volume cannot be classified at all,
 * the recovery is rejected rather than risk overwriting evidence. The only
 * exemption is evidence-image scans — the image is a static file, writes to
 * its host volume cannot destroy it. For physical-drive scans the engine
 * first verifies that the media now behind the positional drive id matches
 * the media bound at scan start; unverifiable or changed media fails closed.
 * The canonical destination — not the caller's spelling — is what the
 * worker writes into. One recovery batch at a time per session.
 *
 * Output files are written flat into dest_dir under sanitized unique names.
 * A file whose source extents no longer carry data reports
 * BB_RECOVER_SOURCE_GONE — even when the engine wrote a zero-filled stub —
 * because zeros are not the file.
 */
int  bb_recover_files(bb_scan_session*, const uint64_t* file_ids, uint32_t count,
                      const char* dest_dir, bb_recover_progress_cb cb,
                      bb_recover_result_cb result_cb, void* user);

/*
 * Extended recovery with folder-structure preservation and conflict policy.
 * opts may be NULL (flat destination, BB_CONFLICT_RENAME).
 */
int  bb_recover_files_ex(bb_scan_session*, const uint64_t* file_ids, uint32_t count,
                         const char* dest_dir, const bb_recover_options* opts,
                         bb_recover_progress_cb cb, bb_recover_result_cb result_cb,
                         void* user);

/*
 * Request a stop without waiting. Safe in recovery callbacks. Completed files
 * remain; a partially written file may remain and is reported as ABORTED.
 * A stopped batch still delivers every result and a final progress update.
 */
void bb_recover_cancel(bb_scan_session*);

/*
 * Retrieve MD5 and SHA-256 hex digests for a file recovered in this session.
 * Returns 1 when found, 0 when not recorded, negative on invalid argument.
 */
int bb_recover_file_hashes(bb_scan_session*, uint64_t file_id,
                           char* md5_out, size_t md5_cap,
                           char* sha256_out, size_t sha256_cap);

/*
 * Keyset page of scan rows in ascending file_id order, strictly after
 * after_file_id (pass 0 for the first page). Fills out[0..*count) with at
 * most limit rows; out must have room for limit entries. *generation is the
 * results generation the rows belong to: file_id values are valid only
 * within it (see bb_file_entry). Every BB_SCAN_EVENT_RESET starts a new
 * generation, so a walk must discard pages whose generation differs and
 * restart from 0. Returns 0 on success, negative on error with bb_last_error
 * set. Fails before bb_scan_start (no scan bound to the session) and never
 * creates a database file. A RESET racing the read is retried internally; the
 * call fails only if the generation keeps changing, so retry it.
 *
 * Read-only, on its own connection, and never waits on the scan lifecycle:
 * it may run while a scan is active, paused or finished. Like every bb_* call
 * it must not overlap bb_scan_destroy on the same session.
 */
int  bb_query_files(bb_scan_session*, uint64_t after_file_id, uint32_t limit,
                    bb_file_entry* out, uint32_t* count, uint32_t* generation);

typedef enum {
  BB_STATUS_ALL           = -1,
  BB_STATUS_DELETED       = 0, // deleted filesystem records (excludes carver%)
  BB_STATUS_EXISTING      = 1, // allocated/existing filesystem records
  BB_STATUS_RECONSTRUCTED = 2  // carved/reconstructed records (source LIKE 'carver%')
} bb_status_filter;

typedef struct {
  int         status;             // bb_status_filter (-1 = all)
  int         include_duplicates; // 0 = hide carver_duplicate, 1 = include
  const char* category;           // NULL/"" = all; Image, Document, Video, Audio, Archive, Other
  const char* query;              // NULL/"" = no name/path substring search
  const char* order_by;           // NULL/"" = id; whitelisted: confidence_desc/asc, size_desc/asc, name_asc/desc, path_asc/desc, date_desc/asc
  uint64_t    size_min;           // bytes; 0 = off
  uint64_t    size_max;           // bytes; 0 = off
  int64_t     date_from;          // unix seconds; 0 = off
  int64_t     date_to;            // unix seconds; 0 = off
  const char* folder_prefix;      // NULL/"" = all; e.g. "/Users/Alice"
  const char* extensions;       // NULL/"" = all; comma-separated list, e.g. "jpg,png" (case-insensitive, dots optional)
} bb_file_filter;

typedef struct {
  bb_file_entry base;
  char          category[32];
  char          extension[32];
  char          source[64];
  int           status;      // 0 = deleted/carved, 1 = existing
  int           confidence;  // 0..100
  int64_t       created_at;  // unix seconds
  int64_t       modified_at; // unix seconds
} bb_file_entry_ex;

typedef struct {
  uint64_t total;
  uint64_t image;
  uint64_t document;
  uint64_t video;
  uint64_t audio;
  uint64_t archive;
  uint64_t other;
  uint64_t deleted_count;
  uint64_t existing_count;
  uint64_t reconstructed_count;
} bb_category_counts;

/*
 * Filtered, sorted page of scan rows with full metadata. Read-only on the
 * query connection; generation-scoped identically to bb_query_files.
 * filter may be NULL (unfiltered, id order).
 */
int bb_query_files_ex(bb_scan_session*, const bb_file_filter* filter,
                      uint32_t offset, uint32_t limit,
                      bb_file_entry_ex* out, uint32_t* count, uint32_t* generation);

/* Filtered total row count, generation-scoped. */
int bb_count_files_ex(bb_scan_session*, const bb_file_filter* filter,
                      uint64_t* total, uint32_t* generation);

/* Category and status breakdown counts for the current scan generation. */
int bb_query_category_counts(bb_scan_session*, bb_category_counts* out, uint32_t* generation);

/* Collect up to max_count matching file_ids under filter for bulk selection. */
int bb_query_file_ids_ex(bb_scan_session*, const bb_file_filter* filter,
                         uint64_t* out, uint32_t max_count, uint32_t* count,
                         uint32_t* generation);

/*
 * Sums size_bytes over the given file ids of the current generation. Ids that
 * are dead or foreign are silently skipped. Read-only.
 */
int bb_query_selected_bytes(bb_scan_session*, const uint64_t* ids, uint32_t count,
                            uint64_t* total_bytes_out, uint32_t* generation);

/*
 * Free-space pre-flight for a recovery destination. Walks up to the nearest
 * existing parent when folder does not exist yet. available_bytes_out receives
 * the free bytes the current user may write. Returns 0 on success, -1 when the
 * path is unusable.
 */
int bb_check_dest_space(const char* folder, uint64_t* available_bytes_out);

typedef struct {
  char     path[512];
  uint64_t file_count;
  uint64_t total_bytes;
} bb_folder_entry;

/* Top directory prefixes and their file counts/sizes for the Explorer Folder Tree. */
int bb_query_folders(bb_scan_session*, bb_folder_entry* out, uint32_t max_count,
                     uint32_t* count, uint32_t* generation);

typedef struct {
  int64_t  timestamp;     // unix seconds
  uint64_t file_ref;      // NTFS MFT ref / inode
  char     action[32];    // DELETE, CREATE, RENAME, MODIFY, ...
  char     filename[256];
  char     reason[128];
} bb_timeline_event;

/* Query USN Journal / forensic timeline events recorded for this scan. */
int bb_query_timeline(bb_scan_session*, uint32_t offset, uint32_t limit,
                      bb_timeline_event* out, uint32_t* count);

/* Bad-sector telemetry collected during this scan session. */
int bb_scan_bad_sectors(bb_scan_session*, uint64_t* out_count,
                        uint64_t* out_lbas, uint32_t max_lbas, uint32_t* out_lba_count);

/*
 * Search the content of the files of a finished scan. The query is a literal
 * (case-insensitive) or, with use_regex set, a regex the engine accepts. The
 * matched files arrive through cb in discovery order, once per file, before
 * this call returns. Returns the match count, or a negative error. A search
 * is refused while the scan is still running or paused. The call is not
 * cancellable: it returns when the whole walk has finished.
 */
typedef void (*bb_content_match_cb)(const bb_file_entry* entry, void* user);
/* progress returns 0 to stop the search; the call then returns -2. */
int bb_content_search(bb_scan_session*, const char* query, int use_regex,
                      int (*progress)(uint64_t current, uint64_t total, void* user),
                      bb_content_match_cb cb, void* user);

// disk layout and health (expert view)
typedef struct {
  int      index;        // 0-based position in the partition table
  char     type[64];     // engine's description of the partition type
  uint64_t start_sector; // 512-byte sectors from the start of the source
  uint64_t size_sectors;
  char     label[128];   // GPT partition name; empty when none
  int      is_active;    // MBR boot flag
} bb_partition_info;
typedef void (*bb_partition_cb)(const bb_partition_info* part, void* user);

/*
 * Enumerate the partition table of a source (drive id or image path). cb runs
 * on the calling thread, once per partition, before this call returns.
 * Returns the partition count or a negative error.
 */
int bb_list_partitions(const char* source_id, bb_partition_cb cb, void* user);

/* Progress of a long read: return 0 to stop the search, nonzero to continue. */
typedef int (*bb_continue_cb)(uint64_t current_sector, uint64_t total_sectors, void* user);

/*
 * Signature search for partitions the partition table no longer lists. Reads
 * the whole source in step_sectors steps (0 picks the default). Found
 * partitions go to cb, which runs on the calling thread. Returns the count,
 * -2 when progress stopped the search, or a negative error. The search cannot
 * resume: a stopped search starts over on the next call.
 */
int bb_find_lost_partitions(const char* source_id, uint32_t step_sectors,
                            bb_continue_cb progress, bb_partition_cb cb, void* user);

/* Image a source (drive id or image path) to a new file. */
typedef enum {
  BB_IMAGE_RAW = 0, /* byte-for-byte copy */
  BB_IMAGE_EWF = 1  /* Expert Witness (.E01) with an MD5 digest */
} bb_image_format;

typedef enum {
  BB_IMAGE_RUNNING  = 0,
  BB_IMAGE_COMPLETE = 1,
  BB_IMAGE_STOPPED  = 2, /* stopped before the whole source was read */
  BB_IMAGE_FAILED   = 3
} bb_image_status;

typedef struct bb_image_job bb_image_job;
typedef void (*bb_image_progress_cb)(uint64_t current_sector, uint64_t total_sectors, void* user);

/*
 * Start imaging. Refused, with NULL and the facade error set, when dest_path
 * already exists, its folder is missing, it is a system location, it lies on
 * the source disk or on a volume that cannot be classified, or the destination
 * has less free space than the source size. The writer runs on its own thread
 * and reports progress through cb; the final call has current == total (or
 * total == 0 on failure). Partial output is written under a temporary name
 * and is not left at dest_path when the run stops.
 */
bb_image_job* bb_image_start(const char* source_id, const char* dest_path, int format,
                             bb_image_progress_cb cb, void* user);
/* Extended imaging: allow_resume=1 resumes matching RAW .part, 0 starts fresh. */
bb_image_job* bb_image_start_ex(const char* source_id, const char* dest_path, int format,
                                int allow_resume, bb_image_progress_cb cb, void* user);
void bb_image_stop(bb_image_job* job);
int bb_image_state(const bb_image_job* job);
/* Writes the MD5 hex digest of the imaged data (both formats) once the run completed; returns its length, 0 when none. */
int bb_image_md5(const bb_image_job* job, char* out, size_t cap);
/* Writes the SHA-256 hex digest of the imaged data once completed; returns its length, 0 when none. */
int bb_image_sha256(const bb_image_job* job, char* out, size_t cap);
/* Returns total bad-sector reads observed during this imaging job. */
uint64_t bb_image_bad_sectors(const bb_image_job* job);
/* Stops the run, waits for the writer to finish, and frees the job. */
void bb_image_destroy(bb_image_job* job);

/*
 * ddrescue-class multipass rescue imaging (RAW only; EWF stays sequential).
 * max_retries: 0..3 passes over confirmed bad sectors. reverse_pass != 0
 * sweeps backward. mapfile_path empty = "<dest>.map". The mapfile is GNU
 * ddrescue-compatible: a rescue can be continued by either tool.
 */
typedef struct {
  int      format;           // bb_image_format
  int      allow_resume;     // 1 = resume from .map + .part when they agree
  int      reverse_pass;     // 1 = backward sweep
  int      max_retries;      // 0..3
  int      read_timeout_ms;  // reserved; 0 = default
  char     mapfile_path[1024]; // empty = "<dest>.map"
} bb_image_options_v2;

bb_image_job* bb_image_start_v2(const char* source_id, const char* dest_path,
                                const bb_image_options_v2* opts,
                                bb_image_progress_cb cb, void* user);

/*
 * Extended imaging options exposing Split-RAW (e.g. 4 GiB FAT32 segments),
 * E01 deflate compression (0..9), E01 case/evidence metadata, and optional
 * ddrescue-class multipass rescue.
 */
typedef struct {
  int      format;                // bb_image_format
  int      allow_resume;          // 1 = resume from .map + .part when they agree
  int      use_rescue;            // 1 = ddrescue 4-phase rescue (RAW monolithic only)
  int      reverse_pass;          // 1 = backward sweep (RAW rescue)
  int      max_retries;           // 0..3 (RAW rescue)
  int      read_timeout_ms;       // per-read hardware timeout in ms; 0 = default
  int      ewf_compression;       // 0 = uncompressed, 1..9 = deflate
  int      reserved;              // must be 0
  uint64_t split_size_bytes;      // RAW split segment size in bytes (0 = monolithic)
  char     mapfile_path[1024];    // empty = "<dest>.map"
  char     case_number[128];      // E01 case number
  char     evidence_number[128];  // E01 evidence number
  char     examiner[128];         // E01 examiner name
  char     notes[512];            // E01 acquisition notes
} bb_image_options_v3;

bb_image_job* bb_image_start_v3(const char* source_id, const char* dest_path,
                                const bb_image_options_v3* opts,
                                bb_image_progress_cb cb, void* user);

/* Canonical bucket count for the UI heatmap. */
#define BB_IMAGE_HEAT_BUCKETS 256

/*
 * Heatmap + phase snapshot for a running rescue. buckets_out receives
 * bucket_count downsampled states (0 untried, 1 good, 2 working, 3 bad).
 * phase_out receives "copying"/"trimming"/"scraping"/"retrying" (or "").
 * Returns 0 when a rescue snapshot exists, -1 otherwise (sequential job,
 * finished job, or bad argument).
 */
int bb_image_map_summary(bb_image_job* job, uint8_t* buckets_out, uint32_t bucket_count,
                         char* phase_out, size_t phase_cap, uint64_t* speed_bps_out,
                         uint64_t* finished_bytes_out, uint64_t* total_bytes_out);

/*
 * Verify an Expert Witness (.E01) image file by recomputing its MD5 digest
 * across all segments. Sets *out_verified to 1 on match, 0 on mismatch/no digest.
 * Writes stored MD5 hex into md5_out when available. Returns 0 on check run, -1 on error.
 */
int bb_ewf_verify(const char* ewf_path, char* md5_out, size_t md5_cap, int* out_verified);

#define BB_SMART_MAX_ATTRIBUTES 30

typedef enum {
  BB_DRIVE_HEALTH_UNKNOWN = 0,
  BB_DRIVE_HEALTH_OK      = 1,
  BB_DRIVE_HEALTH_WARNING = 2,
  BB_DRIVE_HEALTH_FAILING = 3
} bb_drive_health_verdict;

typedef struct {
  uint8_t  id;
  uint8_t  value;           // normalized current value
  uint8_t  worst;           // normalized worst value
  uint8_t  threshold;       // 0 when the drive reports no threshold
  uint16_t flags;           // raw ATA status flags; bit 0 is pre-failure/advisory
  uint8_t  is_prefailure;   // 1 pre-failure, 0 advisory (flags bit 0)
  uint8_t  reserved;        // always 0
  uint64_t raw_value;       // low 48 bits of the vendor raw value, little-endian
  char     name[64];        // common name or Unknown_Attribute
} bb_smart_attribute_info;

typedef struct {
  int  valid;              // 1 when the drive reported SMART data
  char model[128];
  char health[16];         // "Good", "Warning" or "Bad"; empty when unknown
  int  temperature_c;
  int  power_on_hours;
  int  reallocated_sectors;
  int  pending_sectors;
  int  is_ssd;             // 1 solid state, 0 rotational, -1 unknown
  int  is_nvme;
  int  percentage_used;    // NVMe endurance used in percent; -1 when not reported
  bb_drive_health_verdict verdict; // threshold + NVMe critical-warning verdict
  int  available_spare;            // NVMe spare percent; -1 when not reported
  int  available_spare_threshold;  // NVMe spare threshold percent; -1 when not reported
  int  critical_warning;           // NVMe bitmap: bit0 spare low, bit1 temperature, bit2 reliability,
                                   // bit3 media readonly, bit4 volatile backup, bit5 persistent memory
  uint64_t unsafe_shutdowns;       // NVMe; 0 for ATA/unknown
  uint64_t media_errors;           // NVMe media/data integrity errors; 0 for ATA/unknown
  uint64_t total_bytes_written;    // NVMe data units written; ATA host-write estimate when reported
  uint32_t attribute_count;        // entries valid in attributes; ATA only
  uint32_t reserved;               // always 0
  bb_smart_attribute_info attributes[BB_SMART_MAX_ATTRIBUTES];
} bb_drive_health_info;

/*
 * SMART health of a physical drive. Images fail with a negative error.
 * Returns 0 when the query ran (read out->valid); unsupported transport,
 * missing permission, or a platform without a SMART interface yields valid=0.
 */
int bb_drive_health(const char* source_id, bb_drive_health_info* out);

typedef enum {
  BB_TRIM_VERDICT_UNKNOWN        = 0,
  BB_TRIM_VERDICT_NOT_TRIMMED    = 1,
  BB_TRIM_VERDICT_PARTIAL_TRIM   = 2,
  BB_TRIM_VERDICT_TRIMMED_ZEROED = 3
} bb_trim_verdict;

typedef struct {
  int             valid;               // 1 if probe ran on source
  int             is_ssd;              // 1 SSD, 0 HDD, -1 unknown
  int             trim_supported;      // 1 supported/enabled, 0 no, -1 unknown
  int             drat;                // 1 deterministic read after trim, 0 no, -1 unknown
  int             dzat;                // 1 deterministic zeroes after trim (RZAT/NVMe DLFEAT=1), 0 no, -1 unknown
  int             nvme_dlfeat;         // raw NVMe DLFEAT bits 2:0 (0..7), -1 if not NVMe/unavailable
  bb_trim_verdict verdict;             // combined hardware + empirical unallocated-space verdict
  uint32_t        sampled_blocks;      // number of 4 KiB unallocated blocks sampled
  uint32_t        zero_blocks;         // blocks containing all 0x00
  uint32_t        ff_blocks;           // blocks containing all 0xFF
  uint32_t        nonzero_data_blocks; // blocks with surviving non-zero/non-FF data
  uint32_t        elapsed_ms;          // actual probe time in ms (capped <= 500 ms)
  double          zero_ratio;          // [0.0..1.0] fraction of sampled blocks that are deterministic zero/0xFF
  double          mean_entropy;        // mean Shannon entropy [0.0..8.0] of surviving non-zero blocks
  char            summary[256];        // plain-language diagnostic summary (no expert jargon!)
} bb_trim_probe_info;

/*
 * Fast (<= 500 ms) hardware SSD TRIM/DRAT/DZAT & stratified free-space
 * entropy pre-flight probe. Works on both physical drives and disk images.
 * Returns 0 when the probe ran (read out->valid and out->verdict), or -1 on
 * invalid argument or unreadable source (with bb_last_error set).
 */
int bb_probe_trim_status(const char* source_id, bb_trim_probe_info* out);

/*
 * RAID layout detection over 2 to 16 members (drive ids or image paths, all
 * the same size). Read only; reports the layout, it does not assemble a
 * volume to scan. level: 0 RAID0, 1 RAID1, 2 RAID5, 3 RAID6, 4 RAID10,
 * 5 JBOD, 6 RAID1E. member_order lists the input indices in assembled order.
 * Returns 0 when the check ran (read out->valid), or a negative error.
 */
typedef struct {
  int      valid;                 /* 1 when a layout reached the confidence floor */
  int      level;
  int      member_count;
  int      filesystem_confirmed;  /* 1 when the assembled view shows a known filesystem */
  uint64_t block_bytes;           /* stripe size */
  uint64_t data_offset_sectors;   /* per-member start offset */
  double   confidence;            /* 0..1 parity consistency */
  int      member_order[16];
} bb_raid_info;

int bb_raid_detect(const char* const* source_ids, int count, bb_raid_info* out);

/*
 * For heuristic parity layouts, manual_required is set even with a single
 * stripe candidate: parity alone cannot prove the member order/algorithm.
 * Candidates are stripe sizes passing parity checks in the best member order.
 * All RAID consumers accept an explicit source id:
 * raid:level=2;stripe=65536;offset=0;algorithm=0;order=0,1,2|image0|image1|image2
 * Numeric level as above; offset in 512-byte sectors; algorithm 0..3 =
 * left asymmetric, left symmetric, right asymmetric, right symmetric.
 * Order is a permutation of zero-based input indices.
 */
typedef struct {
  bb_raid_info best;
  int manual_required;
  int algorithm;
  int stripe_candidate_count;
  uint64_t stripe_candidates[16];
} bb_raid_layout_report;

int bb_raid_detect_ex(const char* const* source_ids, int count, bb_raid_layout_report* out);

/*
 * Assemble a candidate RAID layout in memory and read up to 4096 bytes at
 * read_offset for live comparison before scanning. Sets *out_fs_confirmed
 * (when non-NULL) to 1 if a known filesystem header is detected at offset 0
 * or in a partition. Returns 0 on success or negative on error.
 */
int bb_raid_preview_candidate(const char* const* source_ids, int count,
                              int level, uint64_t stripe_bytes,
                              uint64_t offset_sectors, int algorithm,
                              const int* order, uint64_t read_offset,
                              uint32_t read_len, uint8_t* out_buf,
                              uint32_t* out_len, int* out_fs_confirmed);

// encryption detection
typedef enum {
  BB_ENCRYPTION_NONE     = 0, // no encrypted container with a reliable signature at the start of the source
  BB_ENCRYPTION_BITLOCKER = 1,
  BB_ENCRYPTION_LUKS1    = 2,
  BB_ENCRYPTION_FILEVAULT2 = 3, // APFS container whose keybag holds an encrypted volume
  BB_ENCRYPTION_LUKS2    = 4,
  BB_ENCRYPTION_VERACRYPT = 5, // reserved for explicitly identified VeraCrypt sources; no reliable magic exists
  BB_ENCRYPTION_IOS_BACKUP = 6, // encrypted iOS iTunes/Finder backup (Manifest.plist IsEncrypted=true)
  BB_ENCRYPTION_ZFS_NATIVE = 7, // OpenZFS native AES-GCM/CCM encrypted pool/dataset
  BB_ENCRYPTION_ECRYPTFS   = 8, // Linux eCryptFS encrypted directory (Synology/QNAP/Ubuntu)
  BB_ENCRYPTION_WD_BRIDGE  = 9  // Western Digital MyBook/MyPassport hardware bridge encryption
} bb_encryption_kind;

/*
 * Detect a BitLocker, LUKS1/LUKS2, or FileVault2 container at the start of a source (drive id or
 * image path). Encrypted partitions behind a partition table are not detected
 * here. Returns a bb_encryption_kind or a negative error.
 */
int bb_detect_encryption(const char* source_id);
/* Detect BitLocker/LUKS1 starting at offset_sectors (512-byte sectors). */
int bb_detect_encryption_at(const char* source_id, uint64_t offset_sectors);

// preview
typedef enum {
  BB_PREVIEW_NONE  = 0, // no preview for this file type
  BB_PREVIEW_IMAGE = 1, // bytes are an image container; the consumer decodes
  BB_PREVIEW_TEXT  = 2, // bytes are text
  BB_PREVIEW_OTHER = 3  // pdf, audio, video: a plain label, no bytes
} bb_preview_kind;

typedef struct {
  bb_preview_kind kind;
  char mime[64];        // empty when unknown
  char note[256];       // plain-language detail, empty when none
} bb_preview_info;

/*
 * Read the preview prefix of one file. Synchronous and read-only: the call
 * takes no lifecycle lock, and it uses its own reader, so it can run while a
 * scan or recovery is active. file_id must belong to the current results
 * generation; a dead id, or any read after a failed RESET clear, fails.
 * cap must be at least the engine preview prefix (64 KiB); a smaller buffer
 * is an error, never a truncated result. Returns the byte count written into
 * buf (0 for BB_PREVIEW_NONE and BB_PREVIEW_OTHER) or a negative error.
 * External tools are never run from this call.
 */
int bb_read_preview(bb_scan_session*, uint64_t file_id, uint8_t* buf,
                    uint32_t cap, bb_preview_info* info);

/*
 * Raw bytes at the start of one file, undecoded (expert view). Same id,
 * generation, failed-reset and physical-media rules as bb_read_preview; cap
 * must be at least the 64 KiB preview prefix. Returns the byte count or a
 * negative error.
 */
int bb_read_prefix(bb_scan_session*, uint64_t file_id, uint8_t* buf, uint32_t cap);

/*
 * Read up to len bytes (clamped to 64 KiB) of a scanned file starting at
 * byte offset. Stores actual bytes read in *out_len (0 when offset >= size).
 */
int bb_read_file_range(bb_scan_session*, uint64_t file_id, uint64_t offset,
                       uint32_t len, uint8_t* buf, uint32_t* out_len);

/*
 * Read up to len bytes (clamped to 64 KiB) from a raw source (drive, image,
 * or assembled raid:/lvm:/ldm: volume) at byte offset.
 */
int bb_read_source_range(const char* source_id, uint64_t offset, uint32_t len,
                         uint8_t* buf, uint32_t* out_len);

/*
 * Search a raw source for up to max_hits byte occurrences of needle (1..64 bytes).
 * Stores byte offsets in out_offsets and count in *out_count.
 */
int bb_hex_search_source(const char* source_id, const uint8_t* needle, uint32_t needle_len,
                         uint64_t* out_offsets, uint32_t max_hits, uint32_t* out_count);

/* Shannon entropy of data in bits/byte (0.0..8.0). */
double bb_calc_entropy(const uint8_t* data, uint32_t len);

/*
 * Decodes a binary structure template at the start of data into JSON
 * {"template":name,"fields":[{name,offset,length,hex,value}]}.
 * template_name NULL/empty auto-detects. Returns the JSON byte count
 * written (excluding the null terminator), -1 when nothing matches or
 * the template is unknown, -2 when json_cap is too small.
 */
int bb_hex_decode_template(const uint8_t* data, uint32_t len, const char* template_name,
                           char* json_out, uint32_t json_cap);

/* Case metadata stored in the session database (metadata_store_case). */
typedef struct {
  char case_number[128];
  char investigator[128];
  char agency[128];
  char notes[1024];
} bb_case_info;

int bb_case_info_get(bb_scan_session*, bb_case_info* out);
int bb_case_info_set(bb_scan_session*, const bb_case_info* info);

typedef struct {
  int  ok;           // 1 when every entry verified
  int  entries;      // entries verified before the walk ended
  int  broken_at;    // 1-based line of the first failure; 0 when none
  char detail[128];  // "ok", "empty", "open failed", or the failure reason
} bb_audit_result;

/*
 * Verify the tamper-evident activity log of this session's scan database.
 * Returns 0 when the check ran (read out->ok), or a negative error.
 */
int bb_audit_verify(bb_scan_session*, bb_audit_result* out);

/*
 * Load the shipped extended and supplemental signatures from a trusted,
 * absolute UTF-8 directory. Returns the added signature count or -1 on
 * failure; a failed update leaves the previous configuration unchanged.
 */
int bb_set_resource_dir(const char* directory);

/*
 * Load or clear an optional user-supplied custom signature overlay JSON file
 * (same schema as resources/signatures-*.json). Pass NULL or "" to clear.
 * Returns 0 on success, -1 on failure (previous overlay stays unchanged).
 */
int bb_set_signature_overlay(const char* json_path);

/*
 * Report signature catalog counts for the current process configuration.
 * Any output pointer may be NULL. Returns 0 on success, -1 on failure.
 */
int bb_signature_stats(uint32_t* total_out, uint32_t* active_out, uint32_t* unique_ext_out);

/*
 * Standalone corrupt photo/video repair tool (JPEG with optional camera donor
 * reference, PNG truncated IDAT/IEND, TIFF/RAW IFD repair, moovless MP4/MOV/
 * BRAW/INSV rebuild with optional reference clip from the same camera).
 * reference_path may be NULL or "". Writes repaired file to output_path.
 * Returns 0 on success (repaired), 1 if file is already intact / no repair needed,
 * -1 on failure (see bb_last_error()).
 */
int bb_repair_media_file(const char* corrupt_path, const char* reference_path,
                         const char* output_path, char* summary_out, size_t summary_cap);

typedef struct {
  int      index;             // 1-based live shadow index or raw sequence number
  int      is_offline_raw;    // 0 = live Windows VSS device, 1 = offline raw VSS store
  int64_t  created_at;        // Unix epoch seconds (0 if unknown)
  uint64_t size_bytes;        // volume size in bytes
  char     id[128];           // GUID hex or shadow identifier
  char     device_path[256];  // \\?\GLOBALROOT\... or "rawvss:<offset>:<guid>"
} bb_vss_snapshot_info;

/*
 * List Volume Shadow Copy snapshots for `source_id` (NULL or "" enumerates
 * live host snapshots; a drive or image path enumerates both matching live
 * snapshots and offline raw on-disk VSS snapshots inside NTFS partitions).
 * Returns 0 on success, -1 on failure.
 */
int bb_list_vss_snapshots(const char* source_id, bb_vss_snapshot_info* out,
                          uint32_t max_count, uint32_t* count);

/*
 * Load (or clear with NULL/"") a user .PFX/.P12 certificate for NTFS EFS
 * ($EFS 0x100) file decryption on Windows. Returns 0 on success, -1 on failure.
 */
int bb_set_efs_pfx(const char* pfx_path, const char* password);

/*
 * Load (or clear with NULL/"") a NIST NSRL RDS known-good MD5 hash set
 * (.txt, .csv, or .sqlite) to filter out known OS/application files.
 * Returns 0 on success, -1 on failure.
 */
int bb_set_nsrl_db(const char* nsrl_path, uint64_t* count_out);

/*
 * Query whether an MD5 hex digest exists in the loaded NSRL hash database.
 * Returns 1 if known-good, 0 if not present or no DB loaded, -1 on bad input.
 */
int bb_nsrl_check_md5(const char* md5_hex);

/*
 * Toggle hiding known-good NSRL OS files from bb_query_files_ex and
 * bb_count_files_ex for this scan session (1 = hide, 0 = show).
 */
int bb_scan_set_hide_known_os(bb_scan_session* session, int hide);

/*
 * Enable Runtime On-the-Fly Imaging for a created (not yet started) scan
 * session: every block read during scanning/recovery is cached once into
 * `dest_image_path` (+ ".rtmap" and ddrescue ".map" sidecars) so degrading
 * hardware is never read twice. Pass NULL or "" to disable. Returns 0 or -1.
 */
int bb_scan_set_runtime_image(bb_scan_session* session, const char* dest_image_path);

/*
 * Configure automatic thermal overheating protection for a scan session:
 * when drive SMART temperature >= `max_temp_c` (0 = disabled, valid 45..90 C),
 * the scan pauses until the drive cools by 5 C. Returns 0 on success, -1 on error.
 */
int bb_scan_set_thermal_limit(bb_scan_session* session, int max_temp_c);

/*
 * Configure selective OS I/O error-code skipping and retry budget for raw
 * physical drive reads (e.g., Win32 ERROR_CRC=23, ERROR_SECTOR_NOT_FOUND=27,
 * ERROR_SEM_TIMEOUT=121, ERROR_IO_DEVICE=1117). Pass count=0 to reset defaults.
 */
int bb_set_io_error_policy(const uint32_t* skip_codes, uint32_t count, int max_retries);

/*
 * Generate a safe, non-destructive JSON partition table repair plan for
 * `source_id` by comparing live partition entries with lost-partition scan
 * candidates. Never modifies the source disk. Returns 0 on success, -1 on error.
 */
int bb_repair_partition_table_preview(const char* source_id,
                                      char* plan_json_out, size_t plan_cap);

/*
 * Apply a partition table repair plan (JSON from bb_repair_partition_table_preview
 * or a user-selected candidate subset) to a raw disk image or non-system physical
 * drive. Writes a CRC-32-verified 34-sector undo backup ("BBPTUNDO") to
 * `undo_backup_path` BEFORE modifying any sector. Refuses the active Windows
 * system disk (fail-closed). Returns 0 on success, -1 on error.
 */
int bb_apply_partition_table_repair(const char* source_id, const char* plan_json,
                                    const char* undo_backup_path);

/*
 * Restore original MBR/GPT sectors from a backup created by
 * bb_apply_partition_table_repair after verifying its magic header and CRC-32.
 * Refuses the active Windows system disk (fail-closed). Returns 0 on success, -1 on error.
 */
int bb_restore_partition_table_undo(const char* source_id, const char* undo_backup_path);

/*
 * Apply a raw byte patch at `byte_offset` (1..65536 bytes) to a raw disk image
 * or non-system physical drive. Writes a CRC-32-verified undo backup ("BBHXUNDO")
 * containing the original bytes to `undo_backup_path` BEFORE modifying the target.
 * Refuses container images, virtual RAID/LVM/VSS, and the active Windows system
 * disk (fail-closed). Returns 0 on success, -1 on error.
 */
int bb_apply_sector_patch(const char* source_id, uint64_t byte_offset,
                          const uint8_t* bytes, uint32_t length,
                          const char* undo_backup_path);

/*
 * Restore original bytes from a backup created by bb_apply_sector_patch after
 * verifying its magic header ("BBHXUNDO"), disk size, and CRC-32.
 * Refuses the active Windows system disk (fail-closed). Returns 0 on success, -1 on error.
 */
int bb_restore_sector_patch_undo(const char* source_id, const char* undo_backup_path);

/*
 * Sector-for-sector disk-to-disk clone from `source_id` to a different
 * physical drive `target_drive_id` (e.g. "\\.\PhysicalDrive2"). Refuses
 * if target == source, target is the Windows system disk, or target is smaller
 * than source. Returns an image job handle (poll/destroy with bb_image_*).
 */
bb_image_job* bb_clone_disk_raw(const char* source_id, const char* target_drive_id,
                                int read_timeout_ms, bb_image_progress_cb cb, void* user);

/*
 * Parse a mobile/SQLite database (iOS sms.db, AddressBook.sqlitedb,
 * CallHistory.storedata, WhatsApp ChatStorage.sqlite / msgstore.db, or generic
 * SQLite) extracting both live rows and deleted freeblock/unallocated/freelist/WAL
 * records into a UTF-8 JSON document. Returns 0 on success, -1 on error.
 */
int bb_extract_mobile_artifacts(const char* db_path, char* json_out, size_t json_cap);

/*
 * Scan `folder_path` recursively for exact duplicate files (size bucket ->
 * 4 KiB head/tail partial SHA-256 -> full SHA-256) and write a UTF-8 JSON report
 * with groups and wasted byte totals. Returns 0 on success, -1 on error.
 */
int bb_find_duplicates(const char* folder_path, char* json_out, size_t json_cap);

/*
 * Analyze directory space usage recursively under `folder_path`, returning top
 * folders and per-extension byte totals as UTF-8 JSON. Returns 0 on success, -1 on error.
 */
int bb_analyze_folder_space(const char* folder_path, char* json_out, size_t json_cap);

/*
 * Interactive template-guided hex field patcher: reads the structure at
 * `struct_offset` in `source_id`, encodes `new_value` into `field_name` of
 * `template_name` (automatically recalculating GPT header CRC-32 when patching
 * "gpt"), writes a CRC-32-verified undo backup to `undo_backup_path`, and commits
 * safely via bb_apply_sector_patch (refuses active Windows system disk).
 */
int bb_patch_hex_template_field(const char* source_id, uint64_t struct_offset,
                                const char* template_name, const char* field_name,
                                const char* new_value, const char* undo_backup_path);

// error strings
/*
 * Return the most recent error string for the calling thread.
 * Thread-local: each thread has its own error slot, overwritten by the next
 * failing bb_* call on that same thread. The returned string is owned by the
 * engine and must not be freed.
 */
const char* bb_last_error(void);

#ifdef __cplusplus
} // extern "C"
#endif

#endif // BYTEBACK_API_H
