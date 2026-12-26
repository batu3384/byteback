#ifndef BYTEBACK_FILE_READER_H
#define BYTEBACK_FILE_READER_H

#include <QByteArray>

#include <atomic>
#include <cstdint>

#include "preview_gate.h"

namespace byteback::shell {

// Reads up to maxBytes of one scanned file through chunked facade range reads
// under a SessionReadLease, checking gate cancellation on every 64 KiB chunk.
// Empty when the session is gone/cancelled, the id is dead, or the file exceeds maxBytes.
QByteArray readWholeFile(PreviewGate& gate, uint64_t fileId, qsizetype maxBytes);

// Overload accepting an additional caller-owned stop flag checked alongside
// PreviewGate::cancelled on every 64 KiB chunk.
QByteArray readWholeFile(PreviewGate& gate, uint64_t fileId, qsizetype maxBytes,
                         const std::atomic<bool>* stopFlag);

} // namespace byteback::shell

#endif // BYTEBACK_FILE_READER_H
