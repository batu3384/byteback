#ifndef BYTEBACK_VIDEO_PREVIEW_H
#define BYTEBACK_VIDEO_PREVIEW_H

#include <QImage>

#include <cstdint>
#include <functional>

namespace byteback::shell {

// Reads len bytes at offset into out, returns the byte count (0 at EOF) or a
// negative error. Backed by the engine in production and by memory in tests.
using VideoReadFn = std::function<int64_t(uint64_t offset, uint32_t len, uint8_t* out)>;

// Extracts the first decodable video frame through Windows' built-in Media
// Foundation (no bundled codecs). The reader is lazy: only the bytes the
// demuxer actually needs are pulled, so multi-GiB camera files cost a few MiB
// of reads. Synchronous — call from a worker thread. durationMsOut (when
// non-null) receives the clip length in milliseconds. Returns a null image
// when the container is unreadable, the codec is missing (HEVC without the
// Windows codec pack), or the stream is corrupt.
QImage renderVideoFrame(const VideoReadFn& reader, uint64_t totalLen, int maxEdge,
                        int64_t* durationMsOut = nullptr, double seekFraction = 0.0);

} // namespace byteback::shell

#endif // BYTEBACK_VIDEO_PREVIEW_H
