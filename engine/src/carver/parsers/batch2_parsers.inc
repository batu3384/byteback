// ---- Phase 1A batch 2: FLAC / CAF / FLP ----
// Appended to bounded_size_parsers.cpp.

// FLAC: "fLaC" + metadata blocks (1-bit last flag, 7-bit type, u24be length).
// After the last block the frame stream begins; exact frame decoding is out
// of scope, so the bound extends across a run of plausible frame-sync bytes
// and stops where the stream clearly breaks.
StructuralParseResult parseFlac(const uint8_t* data, size_t size) {
    StructuralParseResult pr;
    if (!data || size < 8) return pr;
    if (std::memcmp(data, "fLaC", 4) != 0) return pr;
    size_t pos = 4;
    bool sawStreamInfo = false;
    // shortcut: 1024 metadata blocks cap; real files carry a handful.
    for (int blocks = 0; blocks < 1024; ++blocks) {
        if (pos + 4 > size) return pr;
        const bool last = (data[pos] & 0x80) != 0;
        const uint8_t type = data[pos] & 0x7F;
        const uint32_t len = (static_cast<uint32_t>(data[pos + 1]) << 16) |
                             (static_cast<uint32_t>(data[pos + 2]) << 8) |
                             data[pos + 3];
        if (type == 127) return pr; // forbidden padding type
        pos += 4;
        if (pos + len > size) return pr;
        if (type == 0) {
            if (len != 34) return pr; // STREAMINFO is fixed-length
            if (blocks != 0) return pr; // STREAMINFO must be first
            sawStreamInfo = true;
        }
        pos += len;
        if (last) break;
    }
    if (!sawStreamInfo) return pr;
    if (pos >= size) return pr;

    // Frame region: extend across the frame stream. A frame starts with the
    // 14-bit sync 0x3FFE (FF F8/FF F9). We walk sync-to-sync while headers
    // look plausible and stop at the first long non-sync run; the bound is
    // deliberately the end of the probe-backed stream — carving clamps it.
    size_t end = pos;
    size_t scan = pos;
    size_t nonSyncRun = 0;
    while (scan + 2 <= size) {
        if (data[scan] == 0xFF && (data[scan + 1] & 0xFC) == 0xF8) {
            end = scan + 2;
            nonSyncRun = 0;
            scan += 2;
            continue;
        }
        ++scan;
        ++nonSyncRun;
        // shortcut: 4 KiB without a sync means we left the frame stream
        // (frame sizes up to 65535 exist but are rare; larger tolerance
        // inflates carved tails).
        if (nonSyncRun > 4096) break;
    }
    // Include the bytes of the last partial frame region up to the break.
    end = scan - nonSyncRun > end ? end : scan;
    if (end <= pos) return pr;
    pr.valid = true;
    pr.size = end;
    pr.confidence = 82;
    return pr;
}

// CAF (Core Audio Format): "caff" + version/flags, then chunks of
// type[4] + size i64be + payload. The data chunk may legally carry size -1
// (unknown) in a recording scenario, which terminates the file.
StructuralParseResult parseCaf(const uint8_t* data, size_t size) {
    StructuralParseResult pr;
    if (!data || size < 8) return pr;
    if (std::memcmp(data, "caff", 4) != 0) return pr;
    if (!(data[4] == 0 && data[5] == 1)) return pr; // version 1
    size_t pos = 8;
    // shortcut: 4096 chunk cap.
    for (int chunks = 0; chunks < 4096; ++chunks) {
        if (pos + 12 > size) break;
        uint64_t chunkLen = 0;
        for (int i = 0; i < 8; ++i)
            chunkLen = (chunkLen << 8) | data[pos + 4 + i];
        if (chunkLen == 0xFFFFFFFFFFFFFFFFULL) {
            // Unknown-size final chunk: bound at probe end (carve clamps).
            pr.valid = true;
            pr.size = size;
            pr.confidence = 80;
            return pr;
        }
        if (chunkLen > (uint64_t{64} << 30)) break;
        const uint64_t end = pos + 12 + chunkLen;
        if (end <= pos || end > size) break;
        pos = static_cast<size_t>(end);
    }
    if (pos <= 8) return pr;
    pr.valid = true;
    pr.size = pos;
    pr.confidence = 85;
    return pr;
}

// FLP (FL Studio project): "FLhd" + u32le header length + payload, then
// "FLdt" + u32le length + payload. Two fixed chunks bound the file exactly.
StructuralParseResult parseFlp(const uint8_t* data, size_t size) {
    StructuralParseResult pr;
    if (!data || size < 12) return pr;
    if (std::memcmp(data, "FLhd", 4) != 0) return pr;
    const uint32_t hdLen = le32at(data + 4);
    if (hdLen != 6) return pr; // spec fixes the header chunk payload at 6
    if (4 + 4 + hdLen + 8 > size) return pr;
    const size_t dtAt = 4 + 4 + hdLen;
    if (std::memcmp(data + dtAt, "FLdt", 4) != 0) return pr;
    const uint32_t dtLen = le32at(data + dtAt + 4);
    if (dtLen == 0 || dtLen > (512u << 20)) return pr;
    const uint64_t end = dtAt + 8 + static_cast<uint64_t>(dtLen);
    if (end > size) return pr;
    pr.valid = true;
    pr.size = end;
    pr.confidence = 88;
    return pr;
}
