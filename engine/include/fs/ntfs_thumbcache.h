#pragma once

#include "byteback_db.h"
#include "byteback_io.h"
#include <cstring>
#include <atomic>
#include <cctype>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace byteback::ntfs {

inline bool isThumbcacheDbName(const std::string& name) {
    if (name.size() < 10) return false;
    std::string lower;
    lower.reserve(name.size());
    for (char c : name) lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    return lower.find("thumbcache") != std::string::npos && lower.find(".db") != std::string::npos;
}

inline void emitEmbeddedJpegs(const uint8_t* data, size_t n, const FileRecord& parent, int64_t& nextId,
                                const std::function<void(const FileRecord&)>& callback, size_t maxHits = 24) {
    if (!data || n < 4 || maxHits == 0) return;
    size_t i = 0;
    size_t hits = 0;
    while (i + 3 < n && hits < maxHits) {
        if (data[i] != 0xFF || data[i + 1] != 0xD8 || data[i + 2] != 0xFF) {
            ++i;
            continue;
        }
        bool foundEoi = false;
        size_t j = i + 3;
        while (j + 1 < n) {
            if (data[j] == 0xFF && data[j + 1] == 0xD9) {
                j += 2;
                foundEoi = true;
                break;
            }
            ++j;
        }
        const size_t blobLen = j > i ? j - i : 0;
        // ponytail: thumbs are small; missing EOI or >512 KiB is a false SOI, not a file.
        if (!foundEoi || blobLen < 4 || blobLen > (512u * 1024u) || j > n) {
            ++i;
            continue;
        }
        FileRecord fr{};
        fr.id = nextId++;
        fr.parentId = parent.id;
        fr.name = parent.name + "_thumb_" + std::to_string(i) + ".jpg";
        fr.extension = ".jpg";
        if (!parent.path.empty()) fr.path = parent.path + "\\" + fr.name;
        else fr.path = fr.name;
        fr.residentData.assign(data + i, data + j);
        fr.sizeBytes = fr.residentData.size();
        fr.status = 0;
        fr.source = "ntfs_thumbcache";
        fr.confidence = 42;
        fr.category = "Image";
        callback(fr);
        ++hits;
        i = j;
    }
}

inline bool readRecordPrefix(DiskReader& reader, const FileRecord& rec, uint64_t maxBytes,
                             std::vector<uint8_t>& out, std::atomic<bool>* isRunning) {
    out.clear();
    if (maxBytes == 0) return false;
    if (!rec.residentData.empty()) {
        const size_t take = static_cast<size_t>(std::min<uint64_t>(maxBytes, rec.residentData.size()));
        out.assign(rec.residentData.begin(), rec.residentData.begin() + static_cast<std::ptrdiff_t>(take));
        return !out.empty();
    }

    const uint32_t sectorSize = reader.getSectorSize() ? reader.getSectorSize() : 512;

    uint64_t fileBytes = rec.sizeBytes;
    if (fileBytes == 0 && !rec.runs.empty()) {
        for (const auto& run : rec.runs)
            fileBytes += static_cast<uint64_t>(run.sectorCount) * sectorSize;
    }
    if (fileBytes == 0) return false;

    const uint64_t want = std::min(maxBytes, fileBytes);
    out.resize(static_cast<size_t>(want));
    uint64_t copied = 0;

    if (!rec.runs.empty()) {
        for (const auto& run : rec.runs) {
            if (isRunning && !*isRunning) return false;
            const uint64_t runBytes = static_cast<uint64_t>(run.sectorCount) * sectorSize;
            uint64_t offsetInRun = 0;
            while (offsetInRun < runBytes && copied < want) {
                const uint64_t chunk = std::min(runBytes - offsetInRun, want - copied);
                const uint32_t readSize =
                    static_cast<uint32_t>(((chunk + sectorSize - 1) / sectorSize) * sectorSize);
                std::vector<uint8_t> buf(readSize);
                const uint64_t byteOff = run.startSector * sectorSize + offsetInRun;
                auto res = reader.readSectors(byteOff, readSize, buf.data());
                if (!res.success || res.bytesRead == 0) {
                    offsetInRun = runBytes;
                    break;
                }
                const size_t take = static_cast<size_t>(std::min<uint64_t>(chunk, res.bytesRead));
                std::memcpy(out.data() + copied, buf.data(), take);
                copied += take;
                offsetInRun += chunk;
            }
            if (copied >= want) break;
        }
        out.resize(static_cast<size_t>(copied));
        return copied > 0;
    }

    if (rec.startSector == 0) return false;
    const uint32_t readSize =
        static_cast<uint32_t>(((want + sectorSize - 1) / sectorSize) * sectorSize);
    out.resize(readSize);
    auto res = reader.readSectors(rec.startSector * sectorSize, readSize, out.data());
    if (!res.success || res.bytesRead == 0) return false;
    out.resize(static_cast<size_t>(std::min<uint64_t>(want, res.bytesRead)));
    return true;
}

inline size_t emitCmmmThumbnails(const uint8_t* data, size_t n, const FileRecord& parent,
                                 int64_t& nextId,
                                 const std::function<void(const FileRecord&)>& callback,
                                 size_t maxHits = 64) {
    if (!data || n < 24 || maxHits == 0) return 0;
    if (std::memcmp(data, "CMMM", 4) != 0) return 0;

    auto rd32 = [](const uint8_t* p) -> uint32_t {
        return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
    };
    const uint32_t version = rd32(data + 4);
    uint32_t firstOff = rd32(data + 12);
    if (firstOff < 24u || firstOff >= n) firstOff = 24u;

    size_t entryHdrLen = 0;
    size_t idLenOff = 0;
    size_t padLenOff = 0;
    size_t dataLenOff = 0;
    if (version == 20u) {
        entryHdrLen = 56u; idLenOff = 0x18u; padLenOff = 0x1Cu; dataLenOff = 0x20u;
    } else if (version == 21u) {
        entryHdrLen = 48u; idLenOff = 0x10u; padLenOff = 0x14u; dataLenOff = 0x18u;
    } else if (version >= 30u && version <= 32u) {
        entryHdrLen = 56u; idLenOff = 0x10u; padLenOff = 0x14u; dataLenOff = 0x18u;
    } else {
        return 0;
    }

    size_t off = firstOff;
    size_t hits = 0;
    while (off + entryHdrLen <= n && hits < maxHits) {
        if (std::memcmp(data + off, "CMMM", 4) != 0) break;
        const uint32_t entrySize = rd32(data + off + 4);
        if (entrySize < entryHdrLen || entrySize > n - off) break;

        const uint32_t idLen = rd32(data + off + idLenOff);
        const uint32_t padLen = rd32(data + off + padLenOff);
        const uint32_t dataLen = rd32(data + off + dataLenOff);
        const uint64_t payloadRel = static_cast<uint64_t>(entryHdrLen) + idLen + padLen;
        if (dataLen >= 4u && dataLen <= (512u * 1024u) &&
            payloadRel <= entrySize && dataLen <= entrySize - payloadRel) {
            const uint8_t* img = data + off + static_cast<size_t>(payloadRel);
            const char* ext = nullptr;
            if (img[0] == 0xFF && img[1] == 0xD8 && img[2] == 0xFF) {
                ext = ".jpg";
            } else if (dataLen >= 8u && img[0] == 0x89 && img[1] == 0x50 &&
                       img[2] == 0x4E && img[3] == 0x47 && img[4] == 0x0D &&
                       img[5] == 0x0A && img[6] == 0x1A && img[7] == 0x0A) {
                ext = ".png";
            } else if (img[0] == 'B' && img[1] == 'M') {
                ext = ".bmp";
            }
            if (ext) {
                FileRecord fr{};
                fr.id = nextId++;
                fr.parentId = parent.id;
                fr.name = parent.name + "_thumb_" + std::to_string(off) + ext;
                fr.extension = ext;
                if (!parent.path.empty()) fr.path = parent.path + "\\" + fr.name;
                else fr.path = fr.name;
                fr.residentData.assign(img, img + dataLen);
                fr.sizeBytes = fr.residentData.size();
                fr.status = 0;
                fr.source = "ntfs_thumbcache";
                fr.confidence = 55;
                fr.category = "Image";
                callback(fr);
                ++hits;
            }
        }
        off += entrySize;
    }
    return hits;
}

inline void emitThumbcacheThumbnails(DiskReader& reader, const FileRecord& parent, int64_t& nextId,
                                     const std::function<void(const FileRecord&)>& callback,
                                     std::atomic<bool>* isRunning) {
    if (!isThumbcacheDbName(parent.name)) return;
    // Parse both live (status == 1) and deleted Windows thumbcache_*.db CMMM files
    // (emitting only recovered thumbnails with status = 0, never duplicating the live DB).
    // 2 MiB prefix cap keeps metadata scans fast on large thumbcache_*.db files.
    constexpr uint64_t kCap = 2u << 20;
    std::vector<uint8_t> buf;
    if (!readRecordPrefix(reader, parent, kCap, buf, isRunning)) return;
    if (emitCmmmThumbnails(buf.data(), buf.size(), parent, nextId, callback) == 0) {
        emitEmbeddedJpegs(buf.data(), buf.size(), parent, nextId, callback);
    }
}

} // namespace byteback::ntfs
