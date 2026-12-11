#ifndef BYTEBACK_API_H
#define BYTEBACK_API_H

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
int bb_list_drives(bb_drive_cb cb, void* user); // returns count or negative error

// scan lifecycle
/* Unlock kinds for bb_scan_options.unlock_kind. */
typedef enum {
  BB_UNLOCK_NONE               = 0, // source is not encrypted (or is read as is)
  BB_UNLOCK_BITLOCKER_PASSWORD = 1, // BitLocker user password
  BB_UNLOCK_BITLOCKER_RECOVERY = 2, // BitLocker 48-digit recovery key
  BB_UNLOCK_LUKS1              = 3  // LUKS1 passphrase, for a container at the start of the source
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
  BB_RECOVER_ABORTED        = 3, // batch aborted before this file was
                                 // attempted (e.g. worker exit)
} bb_recover_status;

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
void bb_image_stop(bb_image_job* job);
int bb_image_state(const bb_image_job* job);
/* Writes the MD5 hex digest of the imaged data (both formats) once the run completed; returns its length, 0 when none. */
int bb_image_md5(const bb_image_job* job, char* out, size_t cap);
/* Stops the run, waits for the writer to finish, and frees the job. */
void bb_image_destroy(bb_image_job* job);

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
} bb_drive_health_info;

/*
 * SMART health of a physical drive. Images and non-Windows builds fail with a
 * negative error. Returns 0 when the query ran (read out->valid).
 */
int bb_drive_health(const char* source_id, bb_drive_health_info* out);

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

// encryption detection
typedef enum {
  BB_ENCRYPTION_NONE     = 0, // no BitLocker or LUKS1 container at the start of the source
  BB_ENCRYPTION_BITLOCKER = 1,
  BB_ENCRYPTION_LUKS1    = 2
} bb_encryption_kind;

/*
 * Detect a BitLocker or LUKS1 container at the start of a source (drive id or
 * image path). Encrypted partitions behind a partition table are not detected
 * here. Returns a bb_encryption_kind or a negative error.
 */
int bb_detect_encryption(const char* source_id);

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
