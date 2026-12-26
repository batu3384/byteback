#include "file_reader.h"

#include "byteback_api.h"

namespace byteback::shell {

QByteArray readWholeFile(PreviewGate& gate, uint64_t fileId, qsizetype maxBytes)
{
    return readWholeFile(gate, fileId, maxBytes, nullptr);
}

QByteArray readWholeFile(PreviewGate& gate, uint64_t fileId, qsizetype maxBytes,
                         const std::atomic<bool>* stopFlag)
{
    QByteArray out;
    if (maxBytes <= 0) {
        return out;
    }
    SessionReadLease lease = gate.acquire();
    if (!lease.valid()) {
        return out;
    }
    constexpr uint32_t kChunk = 64 * 1024; // bb_read_file_range clamp
    QByteArray chunk(static_cast<qsizetype>(kChunk), Qt::Uninitialized);
    uint64_t offset = 0;
    // One extra chunk past maxBytes tells a hit-the-cap file from an exact fit.
    while (out.size() < maxBytes + static_cast<qsizetype>(kChunk)) {
        if (lease.isCancelled() || (stopFlag != nullptr && stopFlag->load(std::memory_order_acquire))) {
            return {};
        }
        uint32_t got = 0;
        const int rc = bb_read_file_range(lease.session(), fileId, offset, kChunk,
                                          reinterpret_cast<uint8_t*>(chunk.data()), &got);
        if (rc < 0 || got == 0) {
            break;
        }
        if (lease.isCancelled() || (stopFlag != nullptr && stopFlag->load(std::memory_order_acquire))) {
            return {};
        }
        out.append(chunk.constData(), static_cast<qsizetype>(got));
        offset += got;
        if (got < kChunk) {
            break; // short read: EOF
        }
    }
    if (out.size() > maxBytes) {
        return {};
    }
    return out;
}

} // namespace byteback::shell
