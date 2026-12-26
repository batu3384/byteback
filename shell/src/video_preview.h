#ifndef BYTEBACK_VIDEO_PREVIEW_H
#define BYTEBACK_VIDEO_PREVIEW_H

#include <QImage>

#include <cstdint>
#include <functional>

namespace byteback::shell {

// Reads len bytes at offset into out, returns the byte count (0 at EOF) or a
// negative error. Backed by the engine in production and by memory in tests.
using VideoReadFn = std::function<int64_t(uint64_t offset, uint32_t len, uint8_t* out)>;

// Extracts a decodable video frame through Windows' built-in Media Foundation
// (no bundled codecs). The reader is lazy: only the bytes the demuxer actually
// needs are pulled, so multi-GiB camera files cost a few MiB of reads.
// Synchronous — call from a worker thread. durationMsOut (when non-null)
// receives the clip length in milliseconds. Returns a null image when the
// container is unreadable, the codec is missing (HEVC without the Windows
// codec pack), or the stream is corrupt.
QImage renderVideoFrame(const VideoReadFn& reader, uint64_t totalLen, int maxEdge,
                        int64_t* durationMsOut = nullptr, double seekFraction = 0.0);

// Extracts a decodable video frame at an exact millisecond timestamp (clamped
// to the clip duration when known; seekMs < 0 decodes the first frame).
QImage renderVideoFrameAtMs(const VideoReadFn& reader, uint64_t totalLen, int maxEdge,
                            int64_t seekMs, int64_t* durationMsOut = nullptr);

// Session-cached video frame extractor backed by a small bounded LRU (max 3
// active preview files, auto-purged when sessionToken changes, on eviction, or
// on shutdown). Videos up to 32 MiB are extracted once to a temporary file so
// scrubbing seeks directly inside the cached file; larger videos cache hot
// demuxer chunks (ftyp/moov) in memory. When seekMs >= 0, seeks to that exact
// millisecond timestamp; otherwise uses seekFraction in [0.0, 0.995].
QImage renderCachedVideoFrame(uint64_t sessionToken, uint64_t fileId,
                              const VideoReadFn& reader, uint64_t totalLen,
                              int maxEdge, double seekFraction = 0.0,
                              int64_t seekMs = -1,
                              int64_t* durationMsOut = nullptr);

// Probes video clip duration in milliseconds without decoding frames. Reuses
// the bounded cache when sessionToken != 0 and fileId != 0. Returns 0 when
// unavailable or unreadable.
int64_t extractVideoDurationMs(const VideoReadFn& reader, uint64_t totalLen,
                               uint64_t sessionToken = 0, uint64_t fileId = 0);

// Purges cached temporary video preview files. Pass keepSessionToken != 0 to
// evict only entries from other sessions, or 0 to clear all entries.
void purgeVideoPreviewCache(uint64_t keepSessionToken = 0);

} // namespace byteback::shell

#endif // BYTEBACK_VIDEO_PREVIEW_H
