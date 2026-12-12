#pragma once

#include "byteback_fs.h"
#include "byteback_io.h"
#include "fs/partition_scanner.h"
#include "io/vhd_source.h"
#include "recovery/preview_reader.h"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace byteback::fuzz {

inline void runFsParserFuzz(const uint8_t* data, size_t size) {
    if (!data || size < 2) return;
    constexpr size_t kMaxBytes = 256 * 1024;
    const uint8_t selector = data[0];
    const size_t bodySize = std::min(size - 1, kMaxBytes);
    const size_t padded = ((bodySize + 511u) / 512u) * 512u;
    std::vector<uint8_t> image(padded, 0);
    std::memcpy(image.data(), data + 1, bodySize);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(image), 512);
    std::atomic<bool> running{true};
    size_t seen = 0;
    auto sink = [&](const FileRecord&) {
        if (++seen >= 512) running.store(false, std::memory_order_relaxed);
    };

    switch (selector & 3u) {
        case 0: {
            PartitionScanner scanner(&reader);
            (void)scanner.parseTables();
            (void)probeVolumeAt(reader, 0, 512);
            break;
        }
        case 1: {
            NTFSParser parser;
            (void)parser.scanAt(reader, sink, &running, 0, 0, false);
            break;
        }
        case 2: {
            FATParser parser;
            (void)parser.scanAt(reader, sink, &running, 0);
            break;
        }
        default: {
            Ext4Parser parser;
            (void)parser.scanAt(reader, sink, &running, 0);
            break;
        }
    }
}

inline void runPreviewAndContainerFuzz(const uint8_t* data, size_t size) {
    if (!data || size < 2) return;
    constexpr size_t kMaxBytes = 128 * 1024;
    const uint8_t selector = data[0];
    const size_t bodySize = std::min(size - 1, kMaxBytes);

    std::vector<uint8_t> payload;
    std::string err;
    (void)extractVhdPayload(data + 1, bodySize, payload, err);
    (void)extractFixedVhdPayload(data + 1, bodySize, payload, err);

    const size_t padded = ((bodySize + 511u) / 512u) * 512u;
    std::vector<uint8_t> image(padded, 0);
    std::memcpy(image.data(), data + 1, bodySize);

    static constexpr const char* kNames[] = {
        "sample.jpg", "sample.png", "sample.pdf", "sample.mp4",
        "sample.txt", "sample.bin", "sample.webp", "sample.tiff",
    };
    DiskReader reader;
    reader.attachMemoryVolume(std::move(image), 512);
    FileRecord rec;
    rec.id = 1;
    rec.name = kNames[selector & 7u];
    rec.path = "/" + rec.name;
    rec.sizeBytes = bodySize;
    rec.startSector = 0;
    (void)readFilePreview(reader, rec);
}

} // namespace byteback::fuzz
