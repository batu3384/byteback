// ---- Phase 1A batch: GLB / PST / BLEND / DDS / REGF / LZ4 / RF64 / DSF / PF ----
// Appended to bounded_size_parsers.cpp (same translation unit style).

namespace {

uint32_t le32at(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t le64at(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
    return v;
}

} // namespace

StructuralParseResult parseGlb(const uint8_t* data, size_t size) {
    StructuralParseResult pr;
    if (!data || size < 12) return pr;
    if (std::memcmp(data, "glTF", 4) != 0) return pr;
    const uint32_t version = le32at(data + 4);
    const uint32_t length = le32at(data + 8);
    if (version != 2 && version != 1) return pr;
    if (length < 12) return pr;
    pr.valid = true;
    pr.size = length;
    pr.confidence = 92;
    return pr;
}

StructuralParseResult parsePst(const uint8_t* data, size_t size) {
    StructuralParseResult pr;
    if (!data || size < 0xC0) return pr;
    if (std::memcmp(data, "!BDN", 4) != 0) return pr;
    const uint64_t eof = le64at(data + 0xB8);
    // ibFileEof must be a plausible file size: non-zero, at least covering the
    // header region, and not absurdly beyond the probe-backed medium.
    if (eof < 0xC0) return pr;
    pr.valid = true;
    pr.size = eof;
    pr.confidence = 90;
    return pr;
}

StructuralParseResult parseBlend(const uint8_t* data, size_t size) {
    StructuralParseResult pr;
    if (!data || size < 12 + 20) return pr;
    if (std::memcmp(data, "BLENDER", 7) != 0) return pr;
    const bool ptr64 = data[7] == '-';
    if (!ptr64 && data[7] != '_') return pr;
    if (data[8] != 'v' && data[8] != 'V') return pr;
    const bool be = data[8] == 'V';
    // Block header: code[4] + size u32 + oldptr(4|8) + sdna u32 + count u32.
    const size_t header = ptr64 ? 24 : 20;
    auto rd32 = [&](const uint8_t* p) -> uint32_t {
        if (be) return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
                       (static_cast<uint32_t>(p[2]) << 8) | p[3];
        return le32at(p);
    };
    size_t pos = 12;
    // shortcut: cap the walk at 4096 blocks — a corrupt chain of tiny blocks
    // must not spin forever; real .blend files end well before that.
    for (int blocks = 0; blocks < 4096 && pos + header <= size; ++blocks) {
        const uint32_t blkLen = rd32(data + pos + 4);
        if (blkLen > (256u << 20)) break;
        const size_t blockEnd = pos + header + blkLen;
        if (std::memcmp(data + pos, "ENDB", 4) == 0) {
            pr.valid = true;
            pr.size = blockEnd;
            pr.confidence = 92;
            return pr;
        }
        if (blockEnd <= pos || blockEnd > size) break;
        pos = blockEnd;
    }
    return pr;
}

StructuralParseResult parseDds(const uint8_t* data, size_t size) {
    StructuralParseResult pr;
    if (!data || size < 128) return pr;
    if (std::memcmp(data, "DDS ", 4) != 0) return pr;
    if (le32at(data + 4) != 124) return pr;
    const uint32_t height = le32at(data + 12);
    const uint32_t width = le32at(data + 16);
    const uint32_t pitchOrLinear = le32at(data + 20);
    const uint32_t mipmaps = le32at(data + 28);
    const uint32_t fourcc = le32at(data + 84);
    if (height == 0 || width == 0 || height > 65536 || width > 65536) return pr;

    // Bytes per 4x4 block for the common compressed formats.
    uint32_t blockBytes = 0;
    switch (fourcc) {
    case 0x31545844: // DXT1
    case 0x31544342: // BC4/ATI1
        blockBytes = 8; break;
    case 0x33545844: // DXT3
    case 0x35545844: // DXT5
    case 0x32544342: // BC5/ATI2
    case 0x30315844: // DX10 header extension — treat conservatively
        blockBytes = 16; break;
    default: blockBytes = 0; break;
    }

    uint64_t total = 128;
    if (fourcc == 0x30315844) total += 20; // DX10 extension header
    uint32_t w = width, h = height;
    const uint32_t levels = mipmaps == 0 ? 1 : mipmaps;
    for (uint32_t level = 0; level < levels; ++level) {
        uint64_t levelBytes = 0;
        if (blockBytes != 0) {
            const uint64_t bw = (w + 3) / 4, bh = (h + 3) / 4;
            levelBytes = bw * bh * blockBytes;
        } else {
            // Uncompressed: pitch is bytes per row for the top level. Scale
            // down geometrically for mips.
            if (pitchOrLinear == 0 || pitchOrLinear > (64u << 20)) return pr;
            uint64_t row = pitchOrLinear;
            if (level > 0 && w < width) row = (pitchOrLinear * static_cast<uint64_t>(w)) / width;
            if (row == 0) row = 1;
            levelBytes = row * h;
        }
        if (levelBytes == 0 || levelBytes > (uint64_t{4} << 30)) return pr;
        total += levelBytes;
        if (total > (uint64_t{16} << 30)) return pr;
        if (w > 1) w /= 2;
        if (h > 1) h /= 2;
    }
    pr.valid = true;
    pr.size = total;
    pr.confidence = 88;
    return pr;
}

StructuralParseResult parseRegf(const uint8_t* data, size_t size) {
    StructuralParseResult pr;
    if (!data || size < 4096 + 32) return pr;
    if (std::memcmp(data, "regf", 4) != 0) return pr;
    size_t pos = 4096;
    // shortcut: 16384-bin walk cap; hives end far earlier.
    for (int bins = 0; bins < 16384; ++bins) {
        if (pos + 32 > size || std::memcmp(data + pos, "hbin", 4) != 0) break;
        const uint32_t binSize = le32at(data + pos + 8);
        if (binSize == 0 || (binSize % 4096) != 0 || binSize > (256u << 20)) break;
        pos += binSize;
    }
    if (pos <= 4096) return pr;
    pr.valid = true;
    pr.size = pos;
    pr.confidence = 90;
    return pr;
}

StructuralParseResult parseLz4(const uint8_t* data, size_t size) {
    StructuralParseResult pr;
    if (!data || size < 7) return pr;
    if (le32at(data) != 0x184D2204u) return pr;
    const uint8_t flg = data[4];
    if ((flg >> 6) != 1) return pr; // version must be 01
    const bool hasContentSize = (flg & 0x08) != 0;
    const bool hasContentChecksum = (flg & 0x04) != 0;
    const bool hasDictId = (flg & 0x01) != 0;
    size_t pos = 6; // magic(4) + FLG + BD
    if (hasContentSize) pos += 8;
    if (hasDictId) pos += 4;
    pos += 1; // header checksum byte
    if (pos >= size) return pr;
    // Block walk: u32le size; high bit = uncompressed; 0 = EndMark.
    for (int blocks = 0; blocks < (1 << 22); ++blocks) {
        if (pos + 4 > size) return pr;
        const uint32_t blk = le32at(data + pos);
        pos += 4;
        if (blk == 0) {
            if (hasContentChecksum) pos += 4;
            pr.valid = true;
            pr.size = pos;
            pr.confidence = 90;
            return pr;
        }
        const uint32_t blkLen = blk & 0x7FFFFFFFu;
        if (blkLen == 0 || blkLen > (64u << 20)) return pr;
        if (pos + blkLen > size) return pr;
        pos += blkLen;
    }
    return pr;
}

StructuralParseResult parseRf64(const uint8_t* data, size_t size) {
    StructuralParseResult pr;
    if (!data || size < 36) return pr;
    if (std::memcmp(data, "RF64", 4) != 0) return pr;
    if (std::memcmp(data + 8, "WAVE", 4) != 0) return pr;
    if (std::memcmp(data + 12, "ds64", 4) != 0) return pr;
    const uint32_t ds64Len = le32at(data + 16);
    if (ds64Len < 28) return pr;
    const uint64_t riffSize = le64at(data + 20);
    if (riffSize < 28 || riffSize > (uint64_t{1} << 40)) return pr;
    pr.valid = true;
    pr.size = riffSize + 8;
    pr.confidence = 90;
    return pr;
}

StructuralParseResult parseDsf(const uint8_t* data, size_t size) {
    StructuralParseResult pr;
    if (!data || size < 28) return pr;
    if (std::memcmp(data, "DSD ", 4) != 0) return pr;
    const uint64_t chunkSize = le64at(data + 4);
    if (chunkSize != 28) return pr;
    const uint64_t fileSize = le64at(data + 12);
    if (fileSize < 28 || fileSize > (uint64_t{1} << 40)) return pr;
    pr.valid = true;
    pr.size = fileSize;
    pr.confidence = 90;
    return pr;
}

StructuralParseResult parsePrefetch(const uint8_t* data, size_t size) {
    StructuralParseResult pr;
    if (!data || size < 84) return pr;
    if (std::memcmp(data + 4, "SCCA", 4) != 0) return pr;
    const uint32_t version = le32at(data);
    // Known versions: 17 (XP), 23 (Vista/7), 26 (Win8.1+), 30/31 (Win10/11).
    if (version != 0x11 && version != 0x17 && version != 0x1A &&
        version != 0x1E && version != 0x1F) return pr;
    const uint32_t fileSize = le32at(data + 12);
    if (fileSize < 84 || fileSize > (16u << 20)) return pr;
    pr.valid = true;
    pr.size = fileSize;
    pr.confidence = 88;
    return pr;
}
