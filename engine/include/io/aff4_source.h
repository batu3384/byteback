#pragma once

// AFF4 (Advanced Forensics File Format v1.0) forensic disk image container
// reader and writer (UFS Explorer Pro 10 parity).
//
// Standard AFF4 layout: ZIP container carrying:
//   - "information.turtle" (RDF Turtle metadata: aff4:size, aff4:chunkSize,
//     aff4:chunksPerSegment, aff4:compressionMethod)
//   - "<volume_urn>/00000000" (bevy data stream of Stored / Deflate / LZ4 chunks)
//   - "<volume_urn>/00000000.index" (packed {le64 offset, le32 length} per chunk)

#include "io/byte_source.h"

#include <cstdint>
#include <memory>
#include <string>

namespace byteback {

class DiskReader;

namespace aff4 {

// Fast signature probe: ZIP local header carrying "information.turtle" or ".aff4" layout.
bool isAff4File(const std::string& path);

// Open an AFF4 forensic container as a streaming random-access ByteSource.
std::unique_ptr<ByteSource> openAff4ByteSource(const std::string& path, std::string& errOut);

// Write a spec-compliant AFF4 1.0 forensic container (deflate-compressed chunks +
// bevy.index + information.turtle RDF metadata) from any byte buffer or DiskReader.
bool writeAff4ImageFromBuffer(const uint8_t* data, uint64_t size,
                              const std::string& destPath,
                              const std::string& caseName,
                              std::string& errOut,
                              uint32_t chunkSize = 32768u);

bool writeAff4ImageFromReader(DiskReader& reader,
                              const std::string& destPath,
                              const std::string& caseName,
                              std::string& errOut,
                              uint32_t chunkSize = 32768u);

} // namespace aff4
} // namespace byteback
