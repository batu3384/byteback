#ifndef BYTEBACK_PREVIEW_GATE_H
#define BYTEBACK_PREVIEW_GATE_H

#include <cstdint>
#include <shared_mutex>

struct bb_scan_session;

namespace byteback::shell {

// Shared by the scan controller and the image provider. The controller stores
// the session pointer here and clears it under the exclusive lock before the
// session is destroyed, so a preview read that outlives the session sees null.
// sessionToken increments on every session bind/unbind to isolate thumbnail caches.
struct PreviewGate {
    std::shared_mutex mutex;
    bb_scan_session* session = nullptr;
    uint64_t sessionToken = 0;
};

} // namespace byteback::shell

#endif // BYTEBACK_PREVIEW_GATE_H
