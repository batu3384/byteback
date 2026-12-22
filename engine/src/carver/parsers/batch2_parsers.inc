// ---- Phase 1A batch 2: FLAC / CAF / FLP ----
// Appended to bounded_size_parsers.cpp.

// FLAC: "fLaC" + metadata blocks (1-bit last flag, 7-bit type, u24be length).
// After the last block the frame stream begins; stream in bounded 64 KiB chunks
// past the 1 MiB probe window via StreamWindow so multi-MB FLAC tracks never
// silently truncate at 1,048,576 bytes.
StructuralParseResult parseFlacStreaming(const uint8_t* prefix, size_t prefixLen,
                                         uint64_t maxBytes, const BoundedReadFn& readAt) {
    StructuralParseResult pr;
    const uint64_t limit = std::max<uint64_t>(maxBytes, static_cast<uint64_t>(prefixLen));
    if (!prefix || prefixLen < 8 || limit < 8) return pr;
    if (std::memcmp(prefix, "fLaC", 4) != 0) return pr;

    StreamWindow sw(prefix, prefixLen, limit, readAt);
    uint64_t pos = 4;
    bool sawStreamInfo = false;
    for (int blocks = 0; blocks < 1024; ++blocks) {
        uint8_t bh[4];
        if (pos + 4 > limit || !sw.read(pos, 4, bh)) return pr;
        const bool last = (bh[0] & 0x80) != 0;
        const uint8_t type = bh[0] & 0x7F;
        const uint32_t len = (static_cast<uint32_t>(bh[1]) << 16) |
                             (static_cast<uint32_t>(bh[2]) << 8) |
                             bh[3];
        if (type == 127) return pr; // forbidden padding type
        pos += 4;
        if (len > limit - pos) return pr;
        if (type == 0) {
            if (len != 34) return pr; // STREAMINFO is fixed-length
            if (blocks != 0) return pr; // STREAMINFO must be first
            sawStreamInfo = true;
        }
        pos += len;
        if (last) break;
    }
    if (!sawStreamInfo) return pr;
    if (pos >= limit) return pr;

    // Frame region: walk 14-bit sync 0x3FFE (FF F8/FF F9) across 64 KiB chunks.
    const uint64_t frameLimit = std::min<uint64_t>(limit, 256ull << 20);
    uint64_t end = pos;
    uint64_t scan = pos;
    uint64_t nonSyncRun = 0;
    std::vector<uint8_t> chunk(65536);
    bool broken = false;

    while (scan + 2 <= frameLimit && !broken) {
        const uint32_t take = static_cast<uint32_t>(
            std::min<uint64_t>(static_cast<uint64_t>(chunk.size()), frameLimit - scan));
        if (take < 2 || !sw.read(scan, take, chunk.data())) break;
        uint32_t i = 0;
        while (i + 1 < take) {
            if (chunk[i] == 0xFF && (chunk[i + 1] & 0xFC) == 0xF8) {
                end = scan + i + 2;
                nonSyncRun = 0;
                i += 2;
                continue;
            }
            ++i;
            ++nonSyncRun;
            if (nonSyncRun > 16384) {
                scan += i;
                broken = true;
                break;
            }
        }
        if (!broken) {
            // If we ended on the last byte of this chunk, back up 1 byte so a
            // 2-byte sync straddling chunk boundaries is never missed.
            if (i < take && scan + take < frameLimit) {
                scan += i;
            } else {
                scan += take;
            }
        }
    }
    if (scan > nonSyncRun) {
        end = (scan - nonSyncRun > end) ? end : scan;
    }
    if (end <= pos) return pr;
    pr.valid = true;
    pr.size = end;
    pr.confidence = 82;
    return pr;
}

StructuralParseResult parseFlac(const uint8_t* data, size_t size) {
    return parseFlacStreaming(data, size, size, nullptr);
}

// CAF (Core Audio Format): "caff" + version/flags, then chunks of
// type[4] + size i64be + payload. The data chunk may legally carry size -1
// (unknown) in a recording scenario, which terminates the file.
StructuralParseResult parseCafStreaming(const uint8_t* prefix, size_t prefixLen,
                                        uint64_t maxBytes, const BoundedReadFn& readAt) {
    StructuralParseResult pr;
    const uint64_t limit = std::max<uint64_t>(maxBytes, static_cast<uint64_t>(prefixLen));
    if (!prefix || prefixLen < 8 || limit < 8) return pr;
    if (std::memcmp(prefix, "caff", 4) != 0) return pr;
    if (!(prefix[4] == 0 && prefix[5] == 1)) return pr; // version 1
    StreamWindow sw(prefix, prefixLen, limit, readAt);
    uint64_t pos = 8;
    for (int chunks = 0; chunks < 4096; ++chunks) {
        uint8_t ch[12];
        if (pos + 12 > limit || !sw.read(pos, 12, ch)) break;
        uint64_t chunkLen = 0;
        for (int i = 0; i < 8; ++i)
            chunkLen = (chunkLen << 8) | ch[4 + i];
        if (chunkLen == 0xFFFFFFFFFFFFFFFFULL) {
            pr.valid = true;
            pr.size = std::min<uint64_t>(limit, static_cast<uint64_t>(prefixLen));
            pr.confidence = 80;
            return pr;
        }
        if (chunkLen > (uint64_t{64} << 30)) break;
        if (12ull + chunkLen > limit - pos) break;
        pos += 12ull + chunkLen;
    }
    if (pos <= 8) return pr;
    pr.valid = true;
    pr.size = pos;
    pr.confidence = 85;
    return pr;
}

StructuralParseResult parseCaf(const uint8_t* data, size_t size) {
    return parseCafStreaming(data, size, size, nullptr);
}

// FLP (FL Studio project): "FLhd" + u32le header length + payload, then
// "FLdt" + u32le length + payload. Two fixed chunks bound the file exactly.
StructuralParseResult parseFlpStreaming(const uint8_t* prefix, size_t prefixLen,
                                        uint64_t maxBytes, const BoundedReadFn& readAt) {
    StructuralParseResult pr;
    const uint64_t limit = std::max<uint64_t>(maxBytes, static_cast<uint64_t>(prefixLen));
    if (!prefix || prefixLen < 12 || limit < 12) return pr;
    if (std::memcmp(prefix, "FLhd", 4) != 0) return pr;
    const uint32_t hdLen = le32at(prefix + 4);
    if (hdLen != 6) return pr; // spec fixes the header chunk payload at 6
    if (4 + 4 + hdLen + 8 > prefixLen) return pr;
    const size_t dtAt = 4 + 4 + hdLen;
    if (std::memcmp(prefix + dtAt, "FLdt", 4) != 0) return pr;
    const uint32_t dtLen = le32at(prefix + dtAt + 4);
    if (dtLen == 0 || dtLen > (512u << 20)) return pr;
    const uint64_t end = dtAt + 8 + static_cast<uint64_t>(dtLen);
    if (end > limit) return pr;
    StreamWindow sw(prefix, prefixLen, limit, readAt);
    if (!sw.verifyTailIfBeyondPrefix(end)) return pr;
    pr.valid = true;
    pr.size = end;
    pr.confidence = 88;
    return pr;
}

StructuralParseResult parseFlp(const uint8_t* data, size_t size) {
    return parseFlpStreaming(data, size, size, nullptr);
}
