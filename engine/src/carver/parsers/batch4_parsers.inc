// ---- Batch 4: DICOM / AU (Sun audio) / SWF ----
// Appended to bounded_size_parsers.cpp (same translation unit style).

// DICOM: 128-byte preamble + "DICM", then data elements in explicit-VR
// little-endian (the only encoding allowed for the file-meta group, and the
// dominant transfer syntax). Element lengths are header arithmetic, so the
// walk bounds files whose pixel data extends past the probe; element HEADERS
// must lie inside it. Undefined-length elements (sequences, encapsulated
// pixel data) switch to an item walk terminated by FFFE,E0DD.
StructuralParseResult parseDicom(const uint8_t* data, size_t size) {
    StructuralParseResult pr;
    if (!data || size < 132 + 8) return pr;
    if (std::memcmp(data + 128, "DICM", 4) != 0) return pr;

    // VRs are a closed set (DICOM PS3.5). Accepting any two uppercase letters
    // lets trailing junk extend the walk past the file end.
    auto validVr = [](char c0, char c1) {
        static const char* kVrs[] = {
            "AE", "AS", "AT", "CS", "DA", "DS", "DT", "FL", "FD", "IS", "LO", "LT",
            "OB", "OD", "OF", "OL", "OV", "OW", "PN", "SH", "SL", "SQ", "SS", "ST",
            "SV", "TM", "UC", "UI", "UL", "UN", "UR", "US", "UT", "UV",
        };
        for (const char* v : kVrs) {
            if (v[0] == c0 && v[1] == c1) return true;
        }
        return false;
    };
    auto inSet = [](char c0, char c1) {
        // VRs with a 4-byte length at offset 8 (2 reserved bytes first).
        static const char* kLong[] = {"OB", "OW", "OF", "SQ", "UT", "UN", "UR",
                                      "UC", "OD", "OL", "OV", "SV", "UV"};
        for (const char* v : kLong) {
            if (v[0] == c0 && v[1] == c1) return true;
        }
        return false;
    };

    size_t pos = 132;
    size_t end = pos;   // end of the last complete element/item
    int elements = 0;
    bool sawDataset = false; // an element outside the 0x0002 file-meta group
    constexpr uint64_t kMaxElement = 512ull << 20;
    // shortcut: 100k-element walk cap; real files carry hundreds at most.
    while (pos + 8 <= size && elements < 100000) {
        const uint16_t group = static_cast<uint16_t>(data[pos] | (data[pos + 1] << 8));
        if (group == 0 || group == 0xFFFE) break;
        const char vr0 = static_cast<char>(data[pos + 4]);
        const char vr1 = static_cast<char>(data[pos + 5]);
        if (!validVr(vr0, vr1)) break; // implicit VR or junk
        size_t hdr = 8;
        uint64_t len = 0;
        if (inSet(vr0, vr1)) {
            if (pos + 12 > size) break;
            hdr = 12;
            len = le32at(data + pos + 8);
        } else {
            len = static_cast<uint16_t>(data[pos + 6] | (data[pos + 7] << 8));
        }
        if (elements == 0 && group != 0x0002) return pr; // file-meta group must lead
        if (len == 0xFFFFFFFFull) {
            // Undefined length: encapsulated pixel data or sequence — walk
            // the item headers (FFFE,E000 len / FFFE,E0DD 0) until the
            // delimitation or the probe edge.
            size_t ipos = pos + hdr;
            bool closed = false;
            // shortcut: 64k-item cap.
            for (int items = 0; items < 65536; ++items) {
                if (ipos + 8 > size) break;
                if (!(data[ipos] == 0xFE && data[ipos + 1] == 0xFF)) break;
                const uint16_t ielem = static_cast<uint16_t>(data[ipos + 2] | (data[ipos + 3] << 8));
                const uint32_t ilen = le32at(data + ipos + 4);
                if (ielem == 0xE0DD) { // sequence delimitation
                    ipos += 8;
                    closed = true;
                    break;
                }
                if (ielem != 0xE000 || ilen == 0xFFFFFFFFu || ilen > kMaxElement) break;
                if (static_cast<uint64_t>(ipos) + 8 + ilen > (uint64_t{1} << 40)) break;
                ipos += 8 + ilen; // arithmetic: payload need not be in-probe
                end = ipos;
            }
            if (!closed) { pos = ipos; break; } // unverifiable tail: bound at what validated
            pos = ipos;
            end = pos;
            ++elements;
            if (group != 0x0002) sawDataset = true;
            continue;
        }
        if (len > kMaxElement) break;
        const uint64_t elemEnd = static_cast<uint64_t>(pos) + hdr + len;
        if (elemEnd > (uint64_t{1} << 40)) break;
        end = static_cast<size_t>(elemEnd);
        pos = static_cast<size_t>(elemEnd);
        ++elements;
        if (group != 0x0002) sawDataset = true;
    }
    // Meta-group-only walks mean implicit-VR datasets (unboundable here) or
    // junk; a real file always carries dataset elements.
    if (elements < 2 || !sawDataset) return pr;
    pr.valid = true;
    pr.size = end;
    pr.confidence = 80;
    return pr;
}

// AU/Sun audio (.snd): fixed big-endian header — magic, data offset, data
// size, encoding, sample rate, channels. Size is exact when the data size
// is known; 0xFFFFFFFF (streamed/unknown) is unboundable.
StructuralParseResult parseAu(const uint8_t* data, size_t size) {
    StructuralParseResult pr;
    if (!data || size < 24) return pr;
    if (!(data[0] == 0x2E && data[1] == 0x73 && data[2] == 0x6E && data[3] == 0x64)) return pr;
    auto be32 = [](const uint8_t* p) -> uint32_t {
        return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
               (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
    };
    const uint32_t dataOff = be32(data + 4);
    const uint32_t dataLen = be32(data + 8);
    const uint32_t encoding = be32(data + 12);
    const uint32_t rate = be32(data + 16);
    const uint32_t channels = be32(data + 20);
    if (dataOff < 24 || dataOff > (1u << 20)) return pr;
    if (dataLen == 0xFFFFFFFFu) return pr; // unknown size: unboundable
    if (encoding == 0 || encoding > 27) return pr;
    if (rate == 0 || rate > (10u << 20)) return pr;
    if (channels == 0 || channels > 256) return pr;
    const uint64_t total = static_cast<uint64_t>(dataOff) + dataLen;
    if (total > (uint64_t{1} << 40)) return pr;
    pr.valid = true;
    pr.size = total;
    pr.confidence = 85;
    return pr;
}

// SWF Flash: 3-byte sig + version + u32le file length. For uncompressed FWS
// the length IS the file size. For CWS the rest is a zlib stream whose
// inflate end bounds the file exactly (the length field is the DECOMPRESSED
// size and double-checks the walk). ZWS (LZMA) is unboundable here.
StructuralParseResult parseSwf(const uint8_t* data, size_t size) {
    StructuralParseResult pr;
    if (!data || size < 8) return pr;
    const bool fws = std::memcmp(data, "FWS", 3) == 0;
    const bool cws = std::memcmp(data, "CWS", 3) == 0;
    if (!fws && !cws) return pr;
    const uint8_t version = data[3];
    if (version == 0 || version > 40) return pr;
    const uint32_t declared = le32at(data + 4);
    if (declared < 8 || declared > (512ull << 20)) return pr;
    if (fws) {
        // The length field is the only size structure FWS offers, and the
        // 3-byte magic is weak — so cross-check the first RECORD tag header
        // (u16le: type in the top 10 bits, short length in the low 6) when
        // it lies inside the probe. A leading End tag (type 0) or an
        // undefined type means this is not a movie.
        if (size >= 10) {
            const uint16_t tag = static_cast<uint16_t>(data[8] | (data[9] << 8));
            const uint16_t type = tag >> 6;
            if (type == 0 || type > 100) return pr;
        }
        pr.valid = true;
        pr.size = declared;
        pr.confidence = 78;
        return pr;
    }
    // CWS: inflate the zlib stream starting at byte 8.
    z_stream zs{};
    zs.next_in = const_cast<Bytef*>(data + 8);
    zs.avail_in = static_cast<uInt>(std::min<size_t>(size - 8, 0x7FFFFFFFu));
    if (inflateInit2(&zs, MAX_WBITS) != Z_OK) return pr;
    uint8_t sink[4096];
    size_t totalOut = 0;
    const size_t outLimit = 512ull << 20;
    int ret = Z_OK;
    while (ret == Z_OK) {
        zs.next_out = sink;
        zs.avail_out = sizeof(sink);
        ret = inflate(&zs, Z_NO_FLUSH);
        totalOut += sizeof(sink) - zs.avail_out;
        if (totalOut > outLimit) { ret = Z_DATA_ERROR; break; }
        if (zs.avail_in == 0 && ret == Z_OK) break;
    }
    const uint64_t consumed = static_cast<uint64_t>(zs.total_in);
    inflateEnd(&zs);
    if (ret != Z_STREAM_END || consumed == 0) return pr;
    pr.valid = true;
    pr.size = 8 + consumed;
    // The declared length counts the header too: payload should inflate to
    // exactly declared - 8 bytes.
    pr.confidence = (totalOut + 8 == declared) ? 92 : 82;
    return pr;
}
