#pragma once

// AFF4 (Advanced Forensics File Format v1.0) forensic disk image container
// reader and writer (UFS Explorer Pro 10 / c-aff4 / pyaff4 parity).
//
// Full AFF4 v1.0 support:
//   - Standard ZIP and Zip64 archives (>4 GiB archives, >4 GiB entries,
//     >65,535 entries via 0x07064B50 / 0x06064B50 / 0x0001 extra fields)
//   - Subject-grouped RDF/Turtle parser for "information.turtle"
//   - Multi-bevy aff4:ImageStream (<base>/<NNNNNNNN> + .index sorted by ID)
//   - aff4:Map (<map>/map binary 28B map points + <map>/idx target URNs
//     including aff4:Zero and aff4:UnknownData symbolic targets)
//   - Stored, Deflate (RFC 1950/1951), LZ4, and Snappy chunk decompression
//     with strict rejection of unknown compressionMethod URIs
//   - Streaming O(1)-RAM multi-bevy Zip64 writer for multi-GB disk images

#include "io/byte_source.h"

#include <cstdint>
#include <memory>
#include <string>

namespace byteback {

class DiskReader;

namespace aff4 {

// Fast signature probe: ZIP/Zip64 archive carrying "information.turtle".
bool isAff4File(const std::string& path);

// Open an AFF4 forensic container as a streaming random-access ByteSource.
std::unique_ptr<ByteSource> openAff4ByteSource(const std::string& path, std::string& errOut);

// Write a spec-compliant AFF4 1.0 forensic container (deflate-compressed chunks,
// multi-bevy segments + .index + information.turtle RDF metadata, streaming
// ZIP/Zip64 output) from any byte buffer or DiskReader.
bool writeAff4ImageFromBuffer(const uint8_t* data, uint64_t size,
                              const std::string& destPath,
                              const std::string& caseName,
                              std::string& errOut,
                              uint32_t chunkSize = 32768u,
                              uint32_t chunksPerSegment = 1024u);

bool writeAff4ImageFromReader(DiskReader& reader,
                              const std::string& destPath,
                              const std::string& caseName,
                              std::string& errOut,
                              uint32_t chunkSize = 32768u,
                              uint32_t chunksPerSegment = 1024u);

} // namespace aff4
} // namespace byteback
