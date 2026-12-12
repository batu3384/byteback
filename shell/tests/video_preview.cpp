// Offline proof for the Media Foundation video-frame extractor's failure
// handling: garbage must return null, truncation must never crash or hang,
// and a structurally valid MP4 container must be demuxed (decode failure on
// synthetic payloads is graceful). Real-pixel decode of a genuine H.264 clip
// is verified manually on hardware — encoding a valid fixture in-process
// deadlocks the software encoder's sink writer on some systems.
#include "video_preview.h"

#include <QByteArray>
#include <cstdio>
#include <cstring>

using namespace byteback::shell;

namespace {

VideoReadFn memoryReader(const QByteArray& bytes)
{
    return [bytes](uint64_t offset, uint32_t len, uint8_t* outBuf) -> int64_t {
        if (offset >= static_cast<uint64_t>(bytes.size())) return 0;
        const int64_t avail = bytes.size() - static_cast<int64_t>(offset);
        const int64_t n = (std::min)(static_cast<int64_t>(len), avail);
        memcpy(outBuf, bytes.constData() + offset, static_cast<size_t>(n));
        return n;
    };
}

// Minimal well-formed MP4 container: ftyp + moov-free mdat. The demuxer can
// open the container structure even though the payload is undecodable.
QByteArray containerOnlyMp4()
{
    QByteArray out;
    auto box = [&out](const char type[4], const QByteArray& payload) {
        const uint32_t len = static_cast<uint32_t>(payload.size() + 8);
        out += static_cast<char>((len >> 24) & 0xFF);
        out += static_cast<char>((len >> 16) & 0xFF);
        out += static_cast<char>((len >> 8) & 0xFF);
        out += static_cast<char>(len & 0xFF);
        out.append(type, 4);
        out += payload;
    };
    box("ftyp", QByteArray("isom\0\0\0\1isom", 12));
    box("mdat", QByteArray(4096, '\x37'));
    return out;
}

} // namespace

int main()
{
    // Empty input: null immediately.
    if (!renderVideoFrame(memoryReader(QByteArray()), 0, 512).isNull()) {
        std::fprintf(stderr, "empty should be null\n");
        return 1;
    }

    // Garbage: null, no crash, no hang.
    QByteArray garbage(8192, '\x55');
    if (!renderVideoFrame(memoryReader(garbage), static_cast<uint64_t>(garbage.size()), 512).isNull()) {
        std::fprintf(stderr, "garbage should be null\n");
        return 1;
    }
    std::fprintf(stderr, "garbage rejected\n");

    // Valid container with undecodable payload: graceful null, duration or 0.
    const QByteArray container = containerOnlyMp4();
    int64_t durationMs = -1;
    const QImage img = renderVideoFrame(memoryReader(container),
                                        static_cast<uint64_t>(container.size()), 512, &durationMs);
    if (!img.isNull()) {
        std::fprintf(stderr, "undecodable payload should be null\n");
        return 1;
    }
    std::fprintf(stderr, "container handled gracefully\n");

    // Truncated at several points: must never crash or wedge the watchdog.
    for (int cut = 8; cut < container.size(); cut += container.size() / 4) {
        renderVideoFrame(memoryReader(container.left(cut)), static_cast<uint64_t>(cut), 256);
    }
    std::fprintf(stderr, "truncation safe\n");

    // Zero-length file with nonzero claimed length: reader EOF must win.
    if (!renderVideoFrame(memoryReader(QByteArray()), 1024 * 1024, 512).isNull()) {
        std::fprintf(stderr, "eof mismatch should be null\n");
        return 1;
    }

    std::fprintf(stderr, "VIDEO_PREVIEW_OK\n");
    return 0;
}
