#pragma once

#include <cstddef>
#include <cstdint>

namespace byteback {
namespace carver {

// Minimal H.264 bitstream helpers shared by preview extraction and the
// video reconstructor. Exp-Golomb decoding per ITU-T H.264 §9.1.
struct AvcBitReader {
    const uint8_t* data = nullptr;
    size_t size = 0;
    size_t bitPos = 0;

    bool getBit() {
        if (bitPos >= size * 8) return false;
        const size_t byteIdx = bitPos / 8;
        const int bitIdx = 7 - static_cast<int>(bitPos % 8);
        ++bitPos;
        return ((data[byteIdx] >> bitIdx) & 1) != 0;
    }

    uint32_t readUe() {
        int zeros = 0;
        while (!getBit() && zeros < 31) ++zeros;
        if (zeros == 0) return 0;
        uint32_t val = 1;
        for (int i = 0; i < zeros; ++i) val = (val << 1) | (getBit() ? 1u : 0u);
        return val - 1;
    }
};

// Extract width/height from an SPS NAL (with header byte). Handles the
// high-profile chroma/scaling-matrix branches per H.264 §7.3.2.1.1.
inline bool parseAvcSpsDimensions(const uint8_t* nal, size_t nalLen, uint32_t& width, uint32_t& height) {
    if (!nal || nalLen < 8 || (nal[0] & 0x1F) != 7) return false;
    const uint8_t profileIdc = nal[1];
    AvcBitReader br{nal + 1, nalLen - 1};
    br.bitPos = 24; // profile + constraint + level
    br.readUe(); // seq_parameter_set_id
    if (profileIdc == 100 || profileIdc == 110 || profileIdc == 122 || profileIdc == 244 ||
        profileIdc == 44 || profileIdc == 83 || profileIdc == 86 || profileIdc == 118 ||
        profileIdc == 128 || profileIdc == 138 || profileIdc == 139 || profileIdc == 134 ||
        profileIdc == 135) {
        const uint32_t chroma = br.readUe();
        if (chroma == 3) br.getBit();
        br.readUe();
        br.readUe();
        br.getBit();
        if (br.getBit()) {
            const int n = chroma != 3 ? 8 : 12;
            for (int i = 0; i < n; ++i) {
                if (!br.getBit()) continue;
                int last = 8;
                int next = 8;
                const int cnt = i < 6 ? 16 : 64;
                for (int j = 0; j < cnt; ++j) {
                    if (next) {
                        const int delta = static_cast<int>(br.readUe());
                        next = (last + delta + 256) % 256;
                    }
                    last = next ? next : last;
                }
            }
        }
    }
    br.readUe(); // log2_max_frame_num_minus4
    const uint32_t poc = br.readUe();
    if (poc == 0) {
        br.readUe();
    } else if (poc == 1) {
        br.getBit();
        br.readUe();
        br.readUe();
        const uint32_t cycles = br.readUe();
        if (cycles > 255) return false; // H.264 spec max is 255
        for (uint32_t i = 0; i < cycles; ++i) {
            if (br.bitPos >= br.size * 8) return false;
            br.readUe();
        }
    }
    br.readUe(); // max_num_ref_frames
    br.getBit(); // gaps_in_frame_num_allowed_flag
    const uint32_t wMbs = br.readUe() + 1;
    const uint32_t hMap = br.readUe() + 1;
    const bool frameMbsOnly = br.getBit();
    width = wMbs * 16;
    height = (2 - (frameMbsOnly ? 1u : 0u)) * hMap * 16;
    return width > 0 && height > 0;
}

} // namespace carver
} // namespace byteback
