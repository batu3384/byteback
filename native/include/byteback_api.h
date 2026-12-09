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
  char id[256];        // stable engine id (\\\\.\\PhysicalDriveN or posix path)
  char label[256];     // friendly name
  uint64_t size_bytes;
  int    is_removable; // 0/1
  int    is_system;    // 0/1
} bb_drive_info;
typedef void (*bb_drive_cb)(const bb_drive_info* drive, void* user);

/*
 * Enumerate drives through cb.
 * cb fires on an engine worker thread; user is caller-owned and passed through
 * unchanged. Returns the drive count or a negative error.
 */
int bb_list_drives(bb_drive_cb cb, void* user); // returns count or negative error

// scan lifecycle
typedef struct {
  const char* source_id;   // drive id or image path
  int         deep;        // 0 = quick (metadata), 1 = deep (metadata + unallocated carve)
  const char* db_path;     // scan database path
} bb_scan_options;

typedef struct {
  uint64_t bytes_scanned, bytes_total;
  uint32_t files_found;
} bb_scan_progress;
typedef void (*bb_progress_cb)(const bb_scan_progress*, void* user);

typedef struct {
  char     path[1024];
  char     name[256];
  uint64_t size_bytes;
  int      confidence_tier; // 0=poor 1=fair 2=good (mapping decided in impl from existing numeric confidence)
  uint32_t type_tag;        // engine file-type id
} bb_file_entry;
typedef void (*bb_result_cb)(const bb_file_entry* batch, uint32_t count, void* user);

/*
 * Create a scan session.
 * The engine copies the option strings it needs; opts itself remains
 * caller-owned.
 */
bb_scan_session* bb_scan_create(const bb_scan_options* opts);

/*
 * Start a scan session.
 * prog and res fire on engine worker threads; user is caller-owned and passed
 * through unchanged. Callback payload storage is owned by the engine for the
 * duration of each callback.
 */
int  bb_scan_start(bb_scan_session*, bb_progress_cb prog, bb_result_cb res, void* user);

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
 */
int  bb_scan_resume(bb_scan_session*);

/*
 * Destroy a scan session.
 * Blocks until engine worker threads are joined and no callbacks are in
 * flight. After return, the engine no longer uses the caller-owned user
 * pointer supplied with those callbacks.
 */
void bb_scan_destroy(bb_scan_session*); // blocks until no callbacks in flight

// recovery
typedef void (*bb_recover_progress_cb)(uint32_t done, uint32_t total, void* user);

/*
 * Recover files into dest_dir.
 * The engine copies paths and dest_dir as needed; user is caller-owned. cb
 * fires on an engine worker thread, and bb_scan_destroy blocks until no
 * callbacks are in flight.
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
 * its host volume cannot destroy it.
 * The canonical destination — not the caller's spelling — is what the
 * worker writes into. One recovery batch at a time per session.
 *
 * Progress semantics: done counts PROCESSED files, not successes. The ABI
 * carries no per-file status, so a file whose data can no longer be read
 * still advances done. Consumers must verify recovery outcomes by checking
 * that each expected output file exists in dest_dir. Output files are
 * written flat into dest_dir under sanitized unique names.
 *
 * Round-trip limit: bb_file_entry.path is fixed-capacity and scan entries
 * with longer paths are truncated in the entry. A truncated path cannot
 * resolve back to its scan row, so such files are listable but not
 * recoverable through this ABI (the call fails with "not in scan results").
 */
int  bb_recover_files(bb_scan_session*, const char** paths, uint32_t count,
                      const char* dest_dir, bb_recover_progress_cb cb, void* user);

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
