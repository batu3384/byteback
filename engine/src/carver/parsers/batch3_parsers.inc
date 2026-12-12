// ---- Phase 1A batch 3: WavPack / Monkey's Audio / Musepack ----
// Appended to bounded_size_parsers.cpp.

// WavPack: 32-byte little-endian block headers ("wvpk" + ckSize = total
// block minus 8). Walk blocks until the chain breaks. Per the format spec
// (wavpack.com/WavPack5FileFormat.pdf) version must be 0x402..0x410.
StructuralParseResult parseWavpack(const uint8_t* data, size_t size) {
    StructuralParseResult pr;
    if (!data || size < 32) return pr;
    if (std::memcmp(data, "wvpk", 4) != 0) return pr;
    size_t pos = 0;
    // shortcut: 65536-block walk cap.
    for (int blocks = 0; blocks < 65536; ++blocks) {
        if (pos + 32 > size || std::memcmp(data + pos, "wvpk", 4) != 0) break;
        const uint32_t ckSize = le32at(data + pos + 4);
        const uint16_t version = static_cast<uint16_t>(data[pos + 8] | (data[pos + 9] << 8));
        if (version < 0x402 || version > 0x410) break;
        const uint64_t blockTotal = 8 + static_cast<uint64_t>(ckSize);
        if (blockTotal < 32 || blockTotal > (uint64_t{1} << 32)) break;
        if (pos + blockTotal > size) break;
        pos += static_cast<size_t>(blockTotal);
    }
    if (pos < 32) return pr;
    pr.valid = true;
    pr.size = pos;
    pr.confidence = 88;
    return pr;
}

// Monkey's Audio (3.98+): APE_DESCRIPTOR self-describes every region. Total
// file size = descriptorBytes + headerBytes + seekTableBytes + headerDataBytes
// + frameDataBytes (low|high) + terminatingDataBytes, per the MAC SDK.
StructuralParseResult parseApe(const uint8_t* data, size_t size) {
    StructuralParseResult pr;
    if (!data || size < 52) return pr;
    if (std::memcmp(data, "MAC ", 4) != 0 && std::memcmp(data, "MACF", 4) != 0) return pr;
    const uint16_t version = static_cast<uint16_t>(data[4] | (data[5] << 8));
    if (version < 3980 || version > 4990) return pr; // descriptor layout is 3.98+
    const uint32_t descBytes = le32at(data + 8);
    const uint32_t hdrBytes = le32at(data + 12);
    const uint32_t seekBytes = le32at(data + 16);
    const uint32_t hdrDataBytes = le32at(data + 20);
    const uint64_t frameLow = le32at(data + 24);
    const uint64_t frameHigh = le32at(data + 28);
    const uint32_t termBytes = le32at(data + 32);
    if (descBytes < 52 || descBytes > 4096) return pr;
    if (hdrBytes == 0 || hdrBytes > 4096) return pr;
    const uint64_t frameBytes = frameLow | (frameHigh << 32);
    const uint64_t total = static_cast<uint64_t>(descBytes) + hdrBytes + seekBytes +
                           hdrDataBytes + frameBytes + termBytes;
    if (total < descBytes || total > (uint64_t{1} << 40)) return pr;
    pr.valid = true;
    pr.size = total;
    pr.confidence = 90;
    return pr;
}

// Musepack SV8: "MPCK" then packets keyed by two letters with a varint size
// that INCLUDES the key and size bytes themselves. The stream ends at the
// "SE" packet. Older SV7 files ("MP+") are unboundable here.
StructuralParseResult parseMpc(const uint8_t* data, size_t size) {
    StructuralParseResult pr;
    if (!data || size < 8) return pr;
    if (std::memcmp(data, "MPCK", 4) != 0) return pr;
    size_t pos = 4;
    // shortcut: 1M packet cap.
    for (int packets = 0; packets < (1 << 20); ++packets) {
        if (pos + 3 > size) break;
        const uint8_t k0 = data[pos], k1 = data[pos + 1];
        if (!((k0 >= 'A' && k0 <= 'Z') && (k1 >= 'A' && k1 <= 'Z'))) break;
        // varint size, 7 bits per byte, MSB = continuation
        size_t p = pos + 2;
        uint64_t pktSize = 0;
        int nbytes = 0;
        for (;;) {
            if (p >= size || nbytes >= 10) return pr;
            const uint8_t b = data[p++];
            pktSize = (pktSize << 7) | (b & 0x7F);
            ++nbytes;
            if ((b & 0x80) == 0) break;
        }
        const uint64_t hdrLen = 2 + (p - (pos + 2));
        if (pktSize < hdrLen) break;
        const uint64_t pktEnd = pos + pktSize;
        if (pktEnd <= pos || pktEnd > size) break;
        pos = static_cast<size_t>(pktEnd);
        if (k0 == 'S' && k1 == 'E') {
            pr.valid = true;
            pr.size = pos;
            pr.confidence = 90;
            return pr;
        }
    }
    return pr;
}
