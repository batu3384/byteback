#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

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

// Extract VUI timing (num_units_in_tick / time_scale -> timescale & frameDuration)
// from an H.264 SPS NAL per ITU-T H.264 §7.3.2.1.1 + §E.1.1 so 24/25/50/60/120fps
// recordings recover exact playback rate instead of hardcoded 30 fps.
inline bool parseAvcSpsTiming(const uint8_t* nal, size_t nalLen,
                              uint32_t& timescaleOut, uint32_t& frameDurationOut) {
    if (!nal || nalLen < 10 || (nal[0] & 0x1F) != 7) return false;
    std::vector<uint8_t> rbsp;
    rbsp.reserve(nalLen);
    for (size_t i = 1; i < nalLen; ++i) {
        if (i + 2 < nalLen && nal[i] == 0 && nal[i + 1] == 0 && nal[i + 2] == 3) {
            rbsp.push_back(0);
            rbsp.push_back(0);
            i += 2;
            continue;
        }
        rbsp.push_back(nal[i]);
    }
    if (rbsp.size() < 8) return false;
    const uint8_t profileIdc = rbsp[0];
    AvcBitReader br{rbsp.data(), rbsp.size()};
    br.bitPos = 24;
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
                int last = 8, next = 8;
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
    br.readUe();
    const uint32_t poc = br.readUe();
    if (poc == 0) {
        br.readUe();
    } else if (poc == 1) {
        br.getBit();
        br.readUe();
        br.readUe();
        const uint32_t cycles = br.readUe();
        if (cycles > 255) return false;
        for (uint32_t i = 0; i < cycles; ++i) br.readUe();
    }
    br.readUe();
    br.getBit();
    br.readUe();
    br.readUe();
    const bool frameMbsOnly = br.getBit();
    if (!frameMbsOnly) br.getBit(); // mb_adaptive_frame_field_flag
    br.getBit(); // direct_8x8_inference_flag
    if (br.getBit()) { // frame_cropping_flag
        br.readUe(); br.readUe(); br.readUe(); br.readUe();
    }
    if (!br.getBit()) return false; // vui_parameters_present_flag
    auto readBits = [&](int n) -> uint32_t {
        uint32_t v = 0;
        for (int i = 0; i < n; ++i) v = (v << 1) | (br.getBit() ? 1u : 0u);
        return v;
    };
    if (br.getBit()) { // aspect_ratio_info_present_flag
        if (readBits(8) == 255u) { readBits(16); readBits(16); }
    }
    if (br.getBit()) br.getBit(); // overscan_info_present_flag
    if (br.getBit()) { // video_signal_type_present_flag
        readBits(4);
        if (br.getBit()) readBits(24); // colour_description_present_flag
    }
    if (br.getBit()) { br.readUe(); br.readUe(); } // chroma_loc_info_present_flag
    if (!br.getBit()) return false; // timing_info_present_flag
    if (br.bitPos + 65 > br.size * 8) return false;
    const uint32_t numUnits = readBits(32);
    const uint32_t timeScale = readBits(32);
    if (numUnits == 0 || timeScale == 0) return false;
    // Per H.264 §E.2.1: field rate = time_scale / num_units_in_tick, frame rate = time_scale / (2 * num_units_in_tick).
    const double fps = static_cast<double>(timeScale) / (2.0 * static_cast<double>(numUnits));
    if (fps < 5.0 || fps > 240.0) return false;
    timescaleOut = 90000u;
    frameDurationOut = static_cast<uint32_t>(90000.0 / fps + 0.5);
    if (frameDurationOut == 0) frameDurationOut = 3000u;
    return true;
}


// --- H.265/HEVC helpers (ITU-T H.265) --------------------------------------
namespace hevc {

// Strip emulation-prevention bytes (00 00 03 -> 00 00) into out.
// Returns false when the pattern is malformed at the tail.
inline bool stripEmulationPrevention(const uint8_t* data, size_t size, std::vector<uint8_t>& out) {
    out.clear();
    out.reserve(size);
    for (size_t i = 0; i < size; ++i) {
        if (i + 2 < size && data[i] == 0 && data[i + 1] == 0 && data[i + 2] == 3) {
            out.push_back(0);
            out.push_back(0);
            i += 2; // skip the 0x03
            continue;
        }
        out.push_back(data[i]);
    }
    return !out.empty();
}

} // namespace hevc

// Extract width/height from an HEVC SPS NAL (2-byte header included).
// Parses profile_tier_level per ITU-T H.265 7.3.2.2.1/7.3.3 and applies the
// conformance-window crop for 4:2:0/4:2:2 chroma. Returns false on malformed
// input — callers must treat failure as "not decodable", never guess.
inline bool parseHevcSpsDimensions(const uint8_t* nal, size_t nalLen, uint32_t& width, uint32_t& height) {
    if (!nal || nalLen < 12) return false;
    if ((nal[0] & 0x80) != 0) return false;          // forbidden_zero_bit
    if (((nal[0] >> 1) & 0x3F) != 33) return false;  // nal_unit_type SPS
    std::vector<uint8_t> rbsp;
    if (!hevc::stripEmulationPrevention(nal + 2, nalLen - 2, rbsp)) return false;
    if (rbsp.size() < 12) return false;
    AvcBitReader br{rbsp.data(), rbsp.size()};
    // sps_video_parameter_set_id(4) max_sub_layers_minus1(3) temporal_nesting(1)
    br.getBit(); br.getBit(); br.getBit(); br.getBit();
    const uint32_t maxSubLayersMinus1 =
        (br.getBit() ? 4u : 0u) | (br.getBit() ? 2u : 0u) | (br.getBit() ? 1u : 0u);
    br.getBit();
    // profile_tier_level: general part is a fixed 96 bits.
    for (int i = 0; i < 96; ++i) br.getBit();
    bool subProfilePresent[8] = {};
    bool subLevelPresent[8] = {};
    for (uint32_t i = 0; i < maxSubLayersMinus1 && i < 8; ++i) {
        subProfilePresent[i] = br.getBit();
        subLevelPresent[i] = br.getBit();
    }
    if (maxSubLayersMinus1 > 0) {
        for (uint32_t i = maxSubLayersMinus1; i < 8; ++i) {
            br.getBit(); br.getBit(); // reserved_zero_2bits
        }
    }
    for (uint32_t i = 0; i < maxSubLayersMinus1 && i < 8; ++i) {
        if (subProfilePresent[i]) for (int b = 0; b < 88; ++b) br.getBit();
        if (subLevelPresent[i]) for (int b = 0; b < 8; ++b) br.getBit();
    }
    br.readUe(); // sps_seq_parameter_set_id
    const uint32_t chroma = br.readUe();
    if (chroma == 3) br.getBit(); // separate_colour_plane_flag
    const uint32_t picW = br.readUe();
    const uint32_t picH = br.readUe();
    if (picW == 0 || picH == 0 || picW > 65535 || picH > 65535) return false;
    uint32_t cropL = 0, cropR = 0, cropT = 0, cropB = 0;
    if (br.getBit()) { // conformance_window_flag
        cropL = br.readUe();
        cropR = br.readUe();
        cropT = br.readUe();
        cropB = br.readUe();
    }
    // Crop unit size per chroma format (H.265 6.2 table 6-1 semantics).
    uint32_t subW = 1, subH = 1;
    if (chroma == 1) { subW = 2; subH = 2; }       // 4:2:0
    else if (chroma == 2) { subW = 2; subH = 1; }  // 4:2:2
    const uint64_t w = static_cast<uint64_t>(picW) - static_cast<uint64_t>(cropL + cropR) * subW;
    const uint64_t h = static_cast<uint64_t>(picH) - static_cast<uint64_t>(cropT + cropB) * subH;
    if (w == 0 || h == 0 || w > 65535 || h > 65535) return false;
    width = static_cast<uint32_t>(w);
    height = static_cast<uint32_t>(h);
    return true;
}

} // namespace carver
} // namespace byteback
