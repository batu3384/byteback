#ifndef BYTEBACK_FILE_READER_H
#define BYTEBACK_FILE_READER_H

#include <QByteArray>

#include <cstdint>

#include "preview_gate.h"

namespace byteback::shell {

// Reads up to maxBytes of one scanned file through chunked facade range reads.
// Empty when the session is gone, the id is dead, or the file exceeds maxBytes.
QByteArray readWholeFile(PreviewGate& gate, uint64_t fileId, qsizetype maxBytes);

} // namespace byteback::shell

#endif // BYTEBACK_FILE_READER_H
