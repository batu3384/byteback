#pragma once

#include <algorithm>
#include <climits>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace byteback {
namespace carver {

// Minimal H.264 / H.265 bitstream helpers shared by preview extraction and the
// video reconstructor. Exp-Golomb decoding per ITU-T H.264 §9.1 / H.265 §9.2.
struct AvcBitReader {
    const uint8_t* data = nullptr;
    size_t size = 0;
    size_t bitPos = 0;

    bool eof() const { return bitPos >= size * 8; }
    size_t bitsLeft() const { return bitPos < size * 8 ? (size * 8 - bitPos) : 0; }

    bool getBit() {
        if (bitPos >= size * 8) return false;
        const size_t byteIdx = bitPos / 8;
        const int bitIdx = 7 - static_cast<int>(bitPos % 8);
        ++bitPos;
        return ((data[byteIdx] >> bitIdx) & 1) != 0;
    }

    uint32_t readBits(int n) {
        if (n <= 0) return 0;
        if (n > 32) n = 32;
        uint32_t v = 0;
        for (int i = 0; i < n; ++i) {
            v = (v << 1) | (getBit() ? 1u : 0u);
        }
        return v;
    }

    void skipBits(size_t n) {
        const size_t totalBits = size * 8;
        if (n >= totalBits || bitPos >= totalBits - n) {
            bitPos = totalBits;
        } else {
            bitPos += n;
        }
    }

    uint32_t readUe() {
        int zeros = 0;
        while (!eof() && !getBit() && zeros < 31) ++zeros;
        if (zeros == 0) return 0;
        uint32_t val = 1;
        for (int i = 0; i < zeros; ++i) val = (val << 1) | (getBit() ? 1u : 0u);
        return val - 1;
    }

    // Signed Exp-Golomb se(v) per ITU-T H.264 §9.1.1 / H.265 §9.2.1.
    int32_t readSe() {
        const uint32_t codeNum = readUe();
        if (codeNum == 0) return 0;
        const uint32_t mag = (codeNum >> 1) + (codeNum & 1u);
        if ((codeNum & 1u) != 0) {
            return mag > 0x7FFFFFFFu ? INT32_MAX : static_cast<int32_t>(mag);
        }
        return mag > 0x80000000u ? INT32_MIN : static_cast<int32_t>(-static_cast<int64_t>(mag));
    }
};

// Strip H.264/H.265 emulation-prevention bytes (00 00 03 -> 00 00) into out.
inline bool stripEmulationPreventionBytes(const uint8_t* data, size_t size, std::vector<uint8_t>& out) {
    out.clear();
    if (!data || size == 0) return false;
    out.reserve(size);
    int zeros = 0;
    for (size_t i = 0; i < size; ++i) {
        const uint8_t b = data[i];
        if (zeros == 2 && b == 0x03) {
            zeros = 0;
            continue;
        }
        out.push_back(b);
        zeros = (b == 0x00) ? (zeros + 1) : 0;
        if (zeros > 2) zeros = 2;
    }
    return !out.empty();
}

// Find bit index of the RBSP rbsp_stop_one_bit (the final 1-bit in the RBSP).
// Returns rbsp.size() * 8 when no trailing stop bit is present.
inline size_t findRbspBitLimit(const std::vector<uint8_t>& rbsp) {
    for (size_t i = rbsp.size(); i > 0; --i) {
        const uint8_t b = rbsp[i - 1];
        if (b == 0) continue;
        for (int bit = 0; bit < 8; ++bit) {
            if ((b & (1u << bit)) != 0) {
                return (i - 1) * 8 + static_cast<size_t>(7 - bit);
            }
        }
    }
    return rbsp.size() * 8;
}

// Parsed H.264 SPS metadata per ITU-T H.264 §7.3.2.1.1 + §E.1.1.
struct AvcSpsInfo {
    uint8_t profileIdc = 0;
    uint8_t constraintFlags = 0;
    uint8_t levelIdc = 0;
    uint32_t spsId = 0;
    uint32_t chromaFormatIdc = 1;
    bool separateColourPlane = false;
    uint32_t bitDepthLumaMinus8 = 0;
    uint32_t bitDepthChromaMinus8 = 0;
    uint32_t log2MaxFrameNumMinus4 = 0;
    uint32_t picOrderCntType = 0;
    uint32_t log2MaxPicOrderCntLsbMinus4 = 0;
    bool frameMbsOnly = true;
    uint32_t width = 0;
    uint32_t height = 0;
    bool hasTiming = false;
    uint32_t numUnitsInTick = 0;
    uint32_t timeScale = 0;
    uint32_t timescale = 90000;
    uint32_t frameDuration = 3000;
};

// Parse full H.264 SPS NAL (with 1-byte NAL header) after EBSP unescaping.
// Handles High-profile chroma/scaling lists (signed se(v) delta_scale),
// frame_cropping_flag (CropUnitX/CropUnitY), and VUI timing.
inline bool parseAvcSpsInfo(const uint8_t* nal, size_t nalLen, AvcSpsInfo& out) {
    out = AvcSpsInfo{};
    if (!nal || nalLen < 7) return false;
    if ((nal[0] & 0x80) != 0) return false; // forbidden_zero_bit
    if ((nal[0] & 0x1F) != 7) return false; // NAL_SPS

    std::vector<uint8_t> rbsp;
    if (!stripEmulationPreventionBytes(nal + 1, nalLen - 1, rbsp)) return false;
    if (rbsp.size() < 4) return false;

    out.profileIdc = rbsp[0];
    out.constraintFlags = rbsp[1];
    out.levelIdc = rbsp[2];
    const size_t rbspBitLimit = findRbspBitLimit(rbsp);

    AvcBitReader br{rbsp.data(), rbsp.size()};
    br.bitPos = 24;
    out.spsId = br.readUe();
    if (out.spsId > 31) return false;

    const uint8_t p = out.profileIdc;
    if (p == 100 || p == 110 || p == 122 || p == 244 ||
        p == 44 || p == 83 || p == 86 || p == 118 ||
        p == 128 || p == 138 || p == 139 || p == 134 ||
        p == 135) {
        out.chromaFormatIdc = br.readUe();
        if (out.chromaFormatIdc > 3) return false;
        if (out.chromaFormatIdc == 3) out.separateColourPlane = br.getBit();
        out.bitDepthLumaMinus8 = br.readUe();
        out.bitDepthChromaMinus8 = br.readUe();
        if (out.bitDepthLumaMinus8 > 6 || out.bitDepthChromaMinus8 > 6) return false;
        br.getBit(); // qpprime_y_zero_transform_bypass_flag
        if (br.getBit()) { // seq_scaling_matrix_present_flag
            const int n = (out.chromaFormatIdc != 3) ? 8 : 12;
            for (int i = 0; i < n; ++i) {
                if (br.eof()) return false;
                if (!br.getBit()) continue;
                int lastScale = 8;
                int nextScale = 8;
                const int cnt = (i < 6) ? 16 : 64;
                for (int j = 0; j < cnt; ++j) {
                    if (br.eof()) return false;
                    if (nextScale != 0) {
                        const int32_t deltaScale = br.readSe();
                        int sum = (lastScale + static_cast<int>(deltaScale)) % 256;
                        if (sum < 0) sum += 256;
                        nextScale = sum;
                    }
                    lastScale = (nextScale == 0) ? lastScale : nextScale;
                }
            }
        }
    }

    out.log2MaxFrameNumMinus4 = br.readUe();
    if (out.log2MaxFrameNumMinus4 > 12) return false;
    out.picOrderCntType = br.readUe();
    if (out.picOrderCntType == 0) {
        out.log2MaxPicOrderCntLsbMinus4 = br.readUe();
        if (out.log2MaxPicOrderCntLsbMinus4 > 12) return false;
    } else if (out.picOrderCntType == 1) {
        br.getBit(); // delta_pic_order_always_zero_flag
        br.readSe(); // offset_for_non_ref_pic
        br.readSe(); // offset_for_top_to_bottom_field
        const uint32_t cycles = br.readUe();
        if (cycles > 255) return false;
        for (uint32_t i = 0; i < cycles; ++i) {
            if (br.eof()) return false;
            br.readSe(); // offset_for_ref_frame[i]
        }
    } else if (out.picOrderCntType > 2) {
        return false;
    }

    br.readUe(); // max_num_ref_frames
    br.getBit(); // gaps_in_frame_num_value_allowed_flag
    const uint32_t wMbs = br.readUe() + 1;
    const uint32_t hMap = br.readUe() + 1;
    if (wMbs == 0 || hMap == 0 || wMbs > 4096 || hMap > 4096) return false;
    out.frameMbsOnly = br.getBit();
    if (!out.frameMbsOnly) br.getBit(); // mb_adaptive_frame_field_flag
    if (br.bitPos < rbspBitLimit) br.getBit(); // direct_8x8_inference_flag

    uint32_t cropLeft = 0, cropRight = 0, cropTop = 0, cropBottom = 0;
    if (br.bitPos < rbspBitLimit && br.getBit()) { // frame_cropping_flag
        cropLeft = br.readUe();
        cropRight = br.readUe();
        cropTop = br.readUe();
        cropBottom = br.readUe();
    }

    // ITU-T H.264 §7.4.2.1.1 CropUnitX / CropUnitY derivation.
    const uint32_t chromaArrayType = out.separateColourPlane ? 0u : out.chromaFormatIdc;
    uint32_t cropUnitX = 1;
    uint32_t cropUnitY = 2u - (out.frameMbsOnly ? 1u : 0u);
    if (chromaArrayType != 0) {
        const uint32_t subWidthC = (out.chromaFormatIdc == 1 || out.chromaFormatIdc == 2) ? 2u : 1u;
        const uint32_t subHeightC = (out.chromaFormatIdc == 1) ? 2u : 1u;
        cropUnitX = subWidthC;
        cropUnitY = subHeightC * (2u - (out.frameMbsOnly ? 1u : 0u));
    }
    const uint64_t rawW = static_cast<uint64_t>(wMbs) * 16ull;
    const uint64_t rawH = static_cast<uint64_t>(2u - (out.frameMbsOnly ? 1u : 0u)) * hMap * 16ull;
    const uint64_t cropW = (static_cast<uint64_t>(cropLeft) + cropRight) * cropUnitX;
    const uint64_t cropH = (static_cast<uint64_t>(cropTop) + cropBottom) * cropUnitY;
    if (cropW >= rawW || cropH >= rawH) return false;
    const uint64_t finalW = rawW - cropW;
    const uint64_t finalH = rawH - cropH;
    if (finalW == 0 || finalH == 0 || finalW > 65535ull || finalH > 65535ull) return false;
    out.width = static_cast<uint32_t>(finalW);
    out.height = static_cast<uint32_t>(finalH);

    // Optional VUI timing parameters (H.264 §E.1.1).
    if (br.bitPos < rbspBitLimit && br.getBit()) { // vui_parameters_present_flag
        if (br.getBit()) { // aspect_ratio_info_present_flag
            if (br.readBits(8) == 255u) {
                br.skipBits(32);
            }
        }
        if (br.getBit()) br.getBit(); // overscan_info_present_flag
        if (br.getBit()) { // video_signal_type_present_flag
            br.skipBits(4);
            if (br.getBit()) br.skipBits(24); // colour_description_present_flag
        }
        if (br.getBit()) { br.readUe(); br.readUe(); } // chroma_loc_info_present_flag
        if (br.bitPos < rbspBitLimit && br.getBit() && br.bitsLeft() >= 64) { // timing_info_present_flag
            const uint32_t numUnits = br.readBits(32);
            const uint32_t timeScale = br.readBits(32);
            if (numUnits > 0 && timeScale > 0) {
                // H.264 §E.2.1: field rate = time_scale / num_units_in_tick,
                // frame rate = time_scale / (2 * num_units_in_tick).
                const double fps = static_cast<double>(timeScale) / (2.0 * static_cast<double>(numUnits));
                if (fps >= 5.0 && fps <= 240.0) {
                    out.hasTiming = true;
                    out.numUnitsInTick = numUnits;
                    out.timeScale = timeScale;
                    out.timescale = 90000u;
                    out.frameDuration = static_cast<uint32_t>(90000.0 / fps + 0.5);
                    if (out.frameDuration == 0) out.frameDuration = 3000u;
                }
            }
        }
    }
    return true;
}

// Extract width/height from an SPS NAL (with header byte). Handles EBSP
// unescaping, high-profile chroma/scaling-matrix branches, and cropping.
inline bool parseAvcSpsDimensions(const uint8_t* nal, size_t nalLen, uint32_t& width, uint32_t& height) {
    AvcSpsInfo info;
    if (!parseAvcSpsInfo(nal, nalLen, info)) return false;
    width = info.width;
    height = info.height;
    return width > 0 && height > 0;
}

// Extract VUI timing (num_units_in_tick / time_scale -> timescale & frameDuration)
// from an H.264 SPS NAL per ITU-T H.264 §7.3.2.1.1 + §E.1.1 so 24/25/50/60/120fps
// recordings recover exact playback rate instead of hardcoded 30 fps.
inline bool parseAvcSpsTiming(const uint8_t* nal, size_t nalLen,
                              uint32_t& timescaleOut, uint32_t& frameDurationOut) {
    AvcSpsInfo info;
    if (!parseAvcSpsInfo(nal, nalLen, info) || !info.hasTiming) return false;
    timescaleOut = info.timescale;
    frameDurationOut = info.frameDuration;
    return true;
}

// --- H.264 slice header helpers (ITU-T H.264 §7.3.3) -----------------------

// Parse the leading fields of an H.264 slice header:
// first_mb_in_slice, slice_type, pic_parameter_set_id.
inline bool parseAvcSliceHeaderBasic(const uint8_t* nal, size_t len,
                                     uint32_t& firstMbOut, uint32_t& sliceTypeOut,
                                     uint32_t& ppsIdOut) {
    if (!nal || len < 2 || (nal[0] & 0x80) != 0) return false;
    const uint8_t type = nal[0] & 0x1F;
    if (type != 1 && type != 2 && type != 5) return false;
    const size_t prefixLen = std::min<size_t>(len - 1, 24u);
    std::vector<uint8_t> rbsp;
    if (!stripEmulationPreventionBytes(nal + 1, prefixLen, rbsp) || rbsp.empty()) return false;
    AvcBitReader br{rbsp.data(), rbsp.size()};
    firstMbOut = br.readUe();
    if (br.eof()) return false;
    sliceTypeOut = br.readUe();
    if (br.eof()) return false;
    ppsIdOut = br.readUe();
    return sliceTypeOut <= 9 && ppsIdOut <= 255;
}

// Returns true when an H.264 slice NAL starts a new coded picture
// (first_mb_in_slice == 0 per ITU-T H.264 §7.3.3).
inline bool avcSliceStartsNewPicture(const uint8_t* nal, size_t len) {
    if (!nal || len < 2 || (nal[0] & 0x80) != 0) return false;
    const uint8_t type = nal[0] & 0x1F;
    if (type != 1 && type != 2 && type != 5) return true;
    const size_t prefixLen = std::min<size_t>(len - 1, 16u);
    std::vector<uint8_t> rbsp;
    if (!stripEmulationPreventionBytes(nal + 1, prefixLen, rbsp) || rbsp.empty()) return false;
    AvcBitReader br{rbsp.data(), rbsp.size()};
    return br.readUe() == 0;
}

// Extract pic_order_cnt_lsb from an H.264 slice NAL (when pic_order_cnt_type == 0)
// per ITU-T H.264 §7.3.3 for B-frame ctts composition offset synthesis.
inline bool avcSlicePicOrderCntLsb(const uint8_t* nal, size_t len,
                                   uint32_t log2MaxFrameNumMinus4,
                                   uint32_t log2MaxPicOrderCntLsbMinus4,
                                   bool frameMbsOnly,
                                   bool separateColourPlane,
                                   uint32_t& pocLsbOut,
                                   uint32_t* sliceTypeOut = nullptr,
                                   uint32_t* firstMbOut = nullptr) {
    if (!nal || len < 2 || (nal[0] & 0x80) != 0) return false;
    if (log2MaxFrameNumMinus4 > 12 || log2MaxPicOrderCntLsbMinus4 > 12) return false;
    const uint8_t nalType = nal[0] & 0x1F;
    if (nalType != 1 && nalType != 5) return false;

    const size_t prefixLen = std::min<size_t>(len - 1, 32u);
    std::vector<uint8_t> rbsp;
    if (!stripEmulationPreventionBytes(nal + 1, prefixLen, rbsp) || rbsp.empty()) return false;
    AvcBitReader br{rbsp.data(), rbsp.size()};

    const uint32_t firstMb = br.readUe();
    if (br.eof()) return false;
    const uint32_t sliceType = br.readUe();
    if (sliceType > 9 || br.eof()) return false;
    const uint32_t ppsId = br.readUe();
    if (ppsId > 255 || br.eof()) return false;
    if (separateColourPlane) {
        if (br.bitsLeft() < 2) return false;
        br.skipBits(2); // colour_plane_id
    }
    const int frameNumBits = static_cast<int>(log2MaxFrameNumMinus4 + 4u);
    if (br.bitsLeft() < static_cast<size_t>(frameNumBits)) return false;
    br.readBits(frameNumBits); // frame_num
    if (!frameMbsOnly) {
        if (br.eof()) return false;
        if (br.getBit()) { // field_pic_flag
            if (br.eof()) return false;
            br.getBit();   // bottom_field_flag
        }
    }
    if (nalType == 5) {
        if (br.eof()) return false;
        br.readUe(); // idr_pic_id
    }
    const int pocBits = static_cast<int>(log2MaxPicOrderCntLsbMinus4 + 4u);
    if (br.bitsLeft() < static_cast<size_t>(pocBits)) return false;
    pocLsbOut = br.readBits(pocBits);
    if (sliceTypeOut) *sliceTypeOut = sliceType;
    if (firstMbOut) *firstMbOut = firstMb;
    return true;
}

inline bool avcSlicePicOrderCntLsb(const uint8_t* nal, size_t len,
                                   const AvcSpsInfo& sps,
                                   uint32_t& pocLsbOut,
                                   uint32_t* sliceTypeOut = nullptr,
                                   uint32_t* firstMbOut = nullptr) {
    if (sps.picOrderCntType != 0) return false;
    return avcSlicePicOrderCntLsb(nal, len,
                                  sps.log2MaxFrameNumMinus4,
                                  sps.log2MaxPicOrderCntLsbMinus4,
                                  sps.frameMbsOnly,
                                  sps.separateColourPlane,
                                  pocLsbOut, sliceTypeOut, firstMbOut);
}

// --- H.265/HEVC helpers (ITU-T H.265) --------------------------------------
namespace hevc {

// Strip emulation-prevention bytes (00 00 03 -> 00 00) into out.
inline bool stripEmulationPrevention(const uint8_t* data, size_t size, std::vector<uint8_t>& out) {
    return stripEmulationPreventionBytes(data, size, out);
}

} // namespace hevc

// Parsed HEVC SPS metadata per ITU-T H.265 §7.3.2.2.1 + §7.3.3 + §E.2.1.
struct HevcSpsInfo {
    uint8_t generalProfileSpace = 0;
    bool generalTierFlag = false;
    uint8_t generalProfileIdc = 0;
    uint8_t generalProfileCompatibilityFlags[4] = {};
    uint8_t generalConstraintIndicatorFlags[6] = {};
    uint8_t generalLevelIdc = 0;
    uint8_t maxSubLayersMinus1 = 0;
    bool temporalIdNestingFlag = true;
    uint32_t chromaFormatIdc = 1;    // 0=mono, 1=4:2:0, 2=4:2:2, 3=4:4:4
    bool separateColourPlane = false;
    uint32_t bitDepthLumaMinus8 = 0; // 0=8-bit, 2=10-bit, 4=12-bit
    uint32_t bitDepthChromaMinus8 = 0;
    uint32_t log2MaxPicOrderCntLsbMinus4 = 0;
    uint32_t width = 0;
    uint32_t height = 0;
    bool hasTiming = false;
    uint32_t numUnitsInTick = 0;
    uint32_t timeScale = 0;
    uint32_t timescale = 90000;
    uint32_t frameDuration = 3000;
};

// Parse ITU-T H.265 seq_parameter_set_rbsp (2-byte NAL header included).
// Extracts real profile/tier/level, chromaFormatIdc (4:2:0/4:2:2/4:4:4),
// 8/10/12-bit bitDepthLumaMinus8 & bitDepthChromaMinus8, conformance-cropped
// dimensions, and optional VUI framerate timing.
inline bool parseHevcSpsInfo(const uint8_t* nal, size_t nalLen, HevcSpsInfo& out) {
    out = HevcSpsInfo{};
    if (!nal || nalLen < 12) return false;
    if ((nal[0] & 0x80) != 0) return false;          // forbidden_zero_bit
    if (((nal[0] >> 1) & 0x3F) != 33) return false;  // nal_unit_type SPS
    if ((nal[1] & 0x07) == 0) return false;          // nuh_temporal_id_plus1 != 0

    std::vector<uint8_t> rbsp;
    if (!hevc::stripEmulationPrevention(nal + 2, nalLen - 2, rbsp)) return false;
    if (rbsp.size() < 13) return false;

    const size_t rbspBitLimit = findRbspBitLimit(rbsp);
    AvcBitReader br{rbsp.data(), rbsp.size()};

    // sps_video_parameter_set_id(4), sps_max_sub_layers_minus1(3), sps_temporal_id_nesting_flag(1)
    br.skipBits(4);
    out.maxSubLayersMinus1 = static_cast<uint8_t>(br.readBits(3));
    if (out.maxSubLayersMinus1 > 6) return false;
    out.temporalIdNestingFlag = br.getBit();

    // profile_tier_level(1, maxSubLayersMinus1) — general part is 96 bits (bytes 1..12).
    out.generalProfileSpace = static_cast<uint8_t>(br.readBits(2));
    out.generalTierFlag = br.getBit();
    out.generalProfileIdc = static_cast<uint8_t>(br.readBits(5));
    for (int i = 0; i < 4; ++i) {
        out.generalProfileCompatibilityFlags[i] = static_cast<uint8_t>(br.readBits(8));
    }
    for (int i = 0; i < 6; ++i) {
        out.generalConstraintIndicatorFlags[i] = static_cast<uint8_t>(br.readBits(8));
    }
    out.generalLevelIdc = static_cast<uint8_t>(br.readBits(8));

    bool subProfilePresent[8] = {};
    bool subLevelPresent[8] = {};
    for (uint32_t i = 0; i < out.maxSubLayersMinus1 && i < 8; ++i) {
        subProfilePresent[i] = br.getBit();
        subLevelPresent[i] = br.getBit();
    }
    if (out.maxSubLayersMinus1 > 0) {
        for (uint32_t i = out.maxSubLayersMinus1; i < 8; ++i) {
            br.skipBits(2); // reserved_zero_2bits
        }
    }
    for (uint32_t i = 0; i < out.maxSubLayersMinus1 && i < 8; ++i) {
        if (subProfilePresent[i]) br.skipBits(88);
        if (subLevelPresent[i]) br.skipBits(8);
    }

    const uint32_t spsId = br.readUe();
    if (spsId > 15) return false;
    const uint32_t chroma = br.readUe();
    if (chroma > 3) return false;
    out.chromaFormatIdc = chroma;
    if (chroma == 3) out.separateColourPlane = br.getBit();

    const uint32_t picW = br.readUe();
    const uint32_t picH = br.readUe();
    if (picW == 0 || picH == 0 || picW > 65535 || picH > 65535) return false;

    uint32_t cropL = 0, cropR = 0, cropT = 0, cropB = 0;
    if (br.bitPos < rbspBitLimit && br.getBit()) { // conformance_window_flag
        cropL = br.readUe();
        cropR = br.readUe();
        cropT = br.readUe();
        cropB = br.readUe();
    }
    // Crop unit size per chroma format (H.265 Table 6-1).
    uint32_t subW = 1, subH = 1;
    if (!out.separateColourPlane) {
        if (chroma == 1) { subW = 2; subH = 2; }       // 4:2:0
        else if (chroma == 2) { subW = 2; subH = 1; }  // 4:2:2
    }
    const uint64_t cropW = (static_cast<uint64_t>(cropL) + cropR) * subW;
    const uint64_t cropH = (static_cast<uint64_t>(cropT) + cropB) * subH;
    if (cropW >= picW || cropH >= picH) return false;
    out.width = static_cast<uint32_t>(picW - cropW);
    out.height = static_cast<uint32_t>(picH - cropH);
    if (out.width == 0 || out.height == 0) return false;

    // Stop cleanly if a minimal SPS ends right after conformance_window_flag.
    if (br.bitPos >= rbspBitLimit) return true;

    const uint32_t bdLuma = br.readUe();
    if (br.bitPos >= rbspBitLimit) {
        if (bdLuma <= 8) out.bitDepthLumaMinus8 = bdLuma;
        return true;
    }
    const uint32_t bdChroma = br.readUe();
    if (bdLuma > 8 || bdChroma > 8) return false;
    out.bitDepthLumaMinus8 = bdLuma;
    out.bitDepthChromaMinus8 = bdChroma;

    if (br.bitPos >= rbspBitLimit) return true;
    const uint32_t log2Poc = br.readUe();
    if (log2Poc > 12) return true;
    out.log2MaxPicOrderCntLsbMinus4 = log2Poc;

    // Continue through remaining SPS fields to reach optional VUI timing (H.265 §7.3.2.2.1).
    if (br.bitPos >= rbspBitLimit) return true;
    const bool subLayerOrdering = br.getBit();
    const uint32_t startSub = subLayerOrdering ? 0u : static_cast<uint32_t>(out.maxSubLayersMinus1);
    for (uint32_t i = startSub; i <= out.maxSubLayersMinus1; ++i) {
        if (br.bitPos >= rbspBitLimit) return true;
        br.readUe(); // sps_max_dec_pic_buffering_minus1
        br.readUe(); // sps_max_num_reorder_pics
        br.readUe(); // sps_max_latency_increase_plus1
    }
    if (br.bitPos >= rbspBitLimit) return true;
    br.readUe(); // log2_min_luma_coding_block_size_minus3
    br.readUe(); // log2_diff_max_min_luma_coding_block_size
    br.readUe(); // log2_min_luma_transform_block_size_minus2
    br.readUe(); // log2_diff_max_min_luma_transform_block_size
    br.readUe(); // max_transform_hierarchy_depth_inter
    br.readUe(); // max_transform_hierarchy_depth_intra
    if (br.bitPos >= rbspBitLimit) return true;
    if (br.getBit()) { // scaling_list_enabled_flag
        if (br.getBit()) { // sps_scaling_list_data_present_flag
            for (int sizeId = 0; sizeId < 4; ++sizeId) {
                for (int matrixId = 0; matrixId < 6; matrixId += (sizeId == 3 ? 3 : 1)) {
                    if (br.bitPos >= rbspBitLimit) return true;
                    if (!br.getBit()) { // scaling_list_pred_mode_flag == 0
                        br.readUe();
                    } else {
                        const int coefNum = std::min<int>(64, 1 << (4 + (sizeId << 1)));
                        if (sizeId > 1) br.readSe();
                        for (int k = 0; k < coefNum; ++k) {
                            if (br.bitPos >= rbspBitLimit) return true;
                            br.readSe();
                        }
                    }
                }
            }
        }
    }
    if (br.bitPos >= rbspBitLimit) return true;
    br.getBit(); // amp_enabled_flag
    br.getBit(); // sample_adaptive_offset_enabled_flag
    if (br.getBit()) { // pcm_enabled_flag
        br.skipBits(8); // pcm_sample_bit_depth_luma/chroma
        br.readUe();    // log2_min_pcm_luma_coding_block_size_minus3
        br.readUe();    // log2_diff_max_min_pcm_luma_coding_block_size
        br.getBit();    // pcm_loop_filter_disabled_flag
    }
    if (br.bitPos >= rbspBitLimit) return true;
    const uint32_t numStRps = br.readUe();
    if (numStRps > 64) return true;
    std::vector<uint32_t> numDeltaPocs(numStRps, 0);
    for (uint32_t idx = 0; idx < numStRps; ++idx) {
        if (br.bitPos >= rbspBitLimit) return true;
        const bool interPred = (idx != 0) ? br.getBit() : false;
        if (interPred) {
            br.getBit(); // delta_rps_sign
            br.readUe(); // abs_delta_rps_minus1
            const uint32_t refNum = numDeltaPocs[idx - 1];
            uint32_t total = 0;
            for (uint32_t j = 0; j <= refNum; ++j) {
                if (br.bitPos >= rbspBitLimit) return true;
                const bool used = br.getBit();
                const bool useDelta = used ? true : br.getBit();
                if (used || useDelta) ++total;
            }
            numDeltaPocs[idx] = total;
        } else {
            const uint32_t numNeg = br.readUe();
            const uint32_t numPos = br.readUe();
            if (numNeg > 16 || numPos > 16) return true;
            for (uint32_t j = 0; j < numNeg; ++j) {
                if (br.bitPos >= rbspBitLimit) return true;
                br.readUe();
                br.getBit();
            }
            for (uint32_t j = 0; j < numPos; ++j) {
                if (br.bitPos >= rbspBitLimit) return true;
                br.readUe();
                br.getBit();
            }
            numDeltaPocs[idx] = numNeg + numPos;
        }
    }
    if (br.bitPos >= rbspBitLimit) return true;
    if (br.getBit()) { // long_term_ref_pics_present_flag
        const uint32_t numLt = br.readUe();
        if (numLt > 32) return true;
        for (uint32_t i = 0; i < numLt; ++i) {
            br.skipBits(out.log2MaxPicOrderCntLsbMinus4 + 4u);
            br.getBit();
        }
    }
    if (br.bitPos >= rbspBitLimit) return true;
    br.getBit(); // sps_temporal_mvp_enabled_flag
    br.getBit(); // strong_intra_smoothing_enabled_flag
    if (br.bitPos >= rbspBitLimit) return true;
    if (!br.getBit()) return true; // vui_parameters_present_flag

    // H.265 §E.2.1 vui_parameters() up to vui_timing_info_present_flag.
    if (br.getBit()) { // aspect_ratio_info_present_flag
        if (br.readBits(8) == 255u) br.skipBits(32);
    }
    if (br.getBit()) br.getBit(); // overscan_info_present_flag
    if (br.getBit()) { // video_signal_type_present_flag
        br.skipBits(4);
        if (br.getBit()) br.skipBits(24);
    }
    if (br.getBit()) { br.readUe(); br.readUe(); } // chroma_loc_info_present_flag
    br.skipBits(3); // neutral_chroma_indication, field_seq, frame_field_info_present
    if (br.getBit()) { // default_display_window_flag
        br.readUe(); br.readUe(); br.readUe(); br.readUe();
    }
    if (br.bitPos < rbspBitLimit && br.getBit() && br.bitsLeft() >= 64) { // vui_timing_info_present_flag
        const uint32_t numUnits = br.readBits(32);
        const uint32_t timeScale = br.readBits(32);
        if (numUnits > 0 && timeScale > 0) {
            // H.265 §E.3.1: clock tick rate = time_scale / num_units_in_tick.
            const double fps = static_cast<double>(timeScale) / static_cast<double>(numUnits);
            if (fps >= 5.0 && fps <= 240.0) {
                out.hasTiming = true;
                out.numUnitsInTick = numUnits;
                out.timeScale = timeScale;
                out.timescale = 90000u;
                out.frameDuration = static_cast<uint32_t>(90000.0 / fps + 0.5);
                if (out.frameDuration == 0) out.frameDuration = 3000u;
            }
        }
    }
    return true;
}

// Extract width/height from an HEVC SPS NAL (2-byte header included).
inline bool parseHevcSpsDimensions(const uint8_t* nal, size_t nalLen, uint32_t& width, uint32_t& height) {
    HevcSpsInfo info;
    if (!parseHevcSpsInfo(nal, nalLen, info)) return false;
    width = info.width;
    height = info.height;
    return width > 0 && height > 0;
}

// ITU-T H.265 §7.3.6.1: first_slice_segment_in_pic_flag is bit 7 of byte 2
// (immediately after the 2-byte HEVC NAL unit header).
inline bool hevcSliceStartsNewPicture(const uint8_t* nal, size_t len) {
    if (!nal || len < 3) return false;
    if ((nal[0] & 0x80) != 0 || (nal[1] & 0x07) == 0) return false;
    const uint8_t type = (nal[0] >> 1) & 0x3F;
    if (type > 21) return true;
    return (nal[2] & 0x80) != 0;
}

// Parsed HEVC PPS header bits needed for slice_segment_header POC parsing
// per ITU-T H.265 §7.3.2.3.1.
struct HevcPpsInfo {
    uint32_t ppsId = 0;
    uint32_t spsId = 0;
    bool dependentSliceSegmentsEnabled = false;
    bool outputFlagPresent = false;
    uint8_t numExtraSliceHeaderBits = 0;
};

inline bool parseHevcPpsInfo(const uint8_t* nal, size_t nalLen, HevcPpsInfo& out) {
    out = HevcPpsInfo{};
    if (!nal || nalLen < 4) return false;
    if ((nal[0] & 0x80) != 0) return false;
    if (((nal[0] >> 1) & 0x3F) != 34) return false; // NAL_PPS
    if ((nal[1] & 0x07) == 0) return false;
    const size_t prefixLen = std::min<size_t>(nalLen - 2, 16u);
    std::vector<uint8_t> rbsp;
    if (!hevc::stripEmulationPrevention(nal + 2, prefixLen, rbsp) || rbsp.empty()) return false;
    AvcBitReader br{rbsp.data(), rbsp.size()};
    out.ppsId = br.readUe();
    if (out.ppsId > 63 || br.eof()) return false;
    out.spsId = br.readUe();
    if (out.spsId > 15 || br.bitsLeft() < 5) return false;
    out.dependentSliceSegmentsEnabled = br.getBit();
    out.outputFlagPresent = br.getBit();
    out.numExtraSliceHeaderBits = static_cast<uint8_t>(br.readBits(3));
    return true;
}

// Parse slice_pic_order_cnt_lsb from an HEVC VCL slice NAL (2-byte header included)
// per ITU-T H.265 §7.3.6.1. Only succeeds on first_slice_segment_in_pic_flag == 1.
inline bool hevcSlicePicOrderCntLsb(const uint8_t* nal, size_t len,
                                    const HevcSpsInfo& sps,
                                    const HevcPpsInfo* pps,
                                    uint32_t& pocLsbOut,
                                    uint32_t* sliceTypeOut = nullptr,
                                    bool* isIdrOut = nullptr) {
    if (!nal || len < 4) return false;
    if ((nal[0] & 0x80) != 0 || (nal[1] & 0x07) == 0) return false;
    if (sps.log2MaxPicOrderCntLsbMinus4 > 12) return false;
    const uint8_t nalType = (nal[0] >> 1) & 0x3F;
    if (nalType > 21) return false;

    const size_t prefixLen = std::min<size_t>(len - 2, 32u);
    std::vector<uint8_t> rbsp;
    if (!hevc::stripEmulationPrevention(nal + 2, prefixLen, rbsp) || rbsp.empty()) return false;
    AvcBitReader br{rbsp.data(), rbsp.size()};

    const bool firstSlice = br.getBit();
    if (!firstSlice) return false; // dependent/continuation slice has no independent POC header
    if (nalType >= 16 && nalType <= 23) {
        if (br.eof()) return false;
        br.getBit(); // no_output_of_prior_pics_flag
    }
    const uint32_t ppsId = br.readUe();
    if (ppsId > 63 || br.eof()) return false;

    const uint8_t extraBits = pps ? pps->numExtraSliceHeaderBits : 0u;
    if (extraBits > 0) {
        if (br.bitsLeft() < extraBits) return false;
        br.skipBits(extraBits);
    }
    const uint32_t sliceType = br.readUe();
    if (sliceType > 2) return false; // 0=B, 1=P, 2=I
    if (pps && pps->outputFlagPresent) {
        if (br.eof()) return false;
        br.getBit(); // pic_output_flag
    }
    if (sps.separateColourPlane) {
        if (br.bitsLeft() < 2) return false;
        br.skipBits(2); // colour_plane_id
    }

    const bool isIdr = (nalType == 19 || nalType == 20);
    if (isIdrOut) *isIdrOut = isIdr;
    if (sliceTypeOut) *sliceTypeOut = sliceType;
    if (isIdr) {
        pocLsbOut = 0;
        return true;
    }
    const int pocBits = static_cast<int>(sps.log2MaxPicOrderCntLsbMinus4 + 4u);
    if (br.bitsLeft() < static_cast<size_t>(pocBits)) return false;
    pocLsbOut = br.readBits(pocBits);
    return true;
}

// --- AV1 OBU (Open Bitstream Unit) helpers (AOMedia AV1 Spec §5.3) ---------

// Parse an AV1 OBU header with obu_has_size_field == 1 (ISOBMFF av01 form).
inline bool parseAv1ObuHeader(const uint8_t* data, size_t len,
                              uint8_t& obuTypeOut, uint64_t& totalObuBytesOut,
                              size_t& payloadOffOut) {
    if (!data || len < 2) return false;
    const uint8_t hdr = data[0];
    if ((hdr & 0x80) != 0) return false; // obu_forbidden_bit must be 0
    if ((hdr & 0x01) != 0) return false; // obu_reserved_1bit must be 0
    const uint8_t obuType = static_cast<uint8_t>((hdr >> 3) & 0x0F);
    const bool validType = (obuType >= 1 && obuType <= 8) || (obuType == 15);
    if (!validType) return false;
    const bool hasExt = (hdr & 0x04) != 0;
    const bool hasSize = (hdr & 0x02) != 0;
    if (!hasSize) return false;

    size_t pos = 1;
    if (hasExt) {
        if (pos >= len) return false;
        if ((data[pos] & 0x07) != 0) return false; // extension_header_reserved_3bits == 0
        ++pos;
    }

    // Unsigned LEB128 obu_size per AV1 §4.10.5.
    uint64_t obuSize = 0;
    bool terminated = false;
    for (int i = 0; i < 8 && pos < len; ++i) {
        const uint8_t b = data[pos++];
        obuSize |= static_cast<uint64_t>(b & 0x7F) << (7 * i);
        if ((b & 0x80) == 0) {
            terminated = true;
            break;
        }
    }
    if (!terminated || obuSize > 0xFFFFFFFFull) return false;
    if (obuSize > len - pos) return false;

    obuTypeOut = obuType;
    payloadOffOut = pos;
    totalObuBytesOut = pos + obuSize;
    return true;
}

// Check if an AV1 OBU_FRAME (6) or OBU_FRAME_HEADER (3) payload begins a KEY_FRAME.
inline bool isAv1KeyframeObuPayload(const uint8_t* payload, size_t len) {
    if (!payload || len < 1) return false;
    // show_existing_frame (bit 7) == 0, frame_type (bits 6..5) == 0 (KEY_FRAME).
    return (payload[0] & 0xE0) == 0x00;
}

// Validate that [data, data+len) begins with a structurally valid AV1 OBU chain
// containing at least a Temporal Delimiter (2) / Sequence Header (1) + Frame (3/6),
// or consecutive sized OBUs.
inline bool looksLikeAv1ObuStream(const uint8_t* data, size_t len, int* frameCountOut = nullptr) {
    if (frameCountOut) *frameCountOut = 0;
    if (!data || len < 4) return false;
    size_t pos = 0;
    int obus = 0;
    int frames = 0;
    bool sawSeqOrTd = false;
    while (pos < len && obus < 16) {
        uint8_t type = 0;
        uint64_t total = 0;
        size_t payOff = 0;
        if (!parseAv1ObuHeader(data + pos, len - pos, type, total, payOff)) break;
        if (total == 0) break;
        if (type == 1 || type == 2) sawSeqOrTd = true;
        if (type == 3 || type == 6) ++frames;
        pos += static_cast<size_t>(total);
        ++obus;
    }
    if (frameCountOut) *frameCountOut = frames;
    return obus >= 2 && (sawSeqOrTd || frames >= 1);
}

// Parsed AV1 Sequence Header OBU (AOMedia AV1 Spec §5.5.1) for av1C synthesis.
struct Av1SeqInfo {
    uint8_t seqProfile = 0;
    uint8_t seqLevelIdx0 = 8; // default 4.0
    uint8_t seqTier0 = 0;
    bool highBitDepth = false;
    bool twelveBit = false;
    bool monochrome = false;
    bool subsamplingX = true;
    bool subsamplingY = true;
    uint8_t chromaSamplePosition = 0;
    uint32_t width = 0;
    uint32_t height = 0;
};

inline bool parseAv1SequenceHeader(const uint8_t* payload, size_t len, Av1SeqInfo& out) {
    out = Av1SeqInfo{};
    if (!payload || len < 4) return false;
    AvcBitReader br{payload, len};
    out.seqProfile = static_cast<uint8_t>(br.readBits(3));
    if (out.seqProfile > 2) return false;
    const bool stillPicture = br.getBit();
    (void)stillPicture;
    const bool reducedHeader = br.getBit();
    if (reducedHeader) {
        out.seqLevelIdx0 = static_cast<uint8_t>(br.readBits(5));
        out.seqTier0 = 0;
    } else {
        const bool timingInfoPresent = br.getBit();
        bool decoderModelInfoPresent = false;
        uint32_t bufferDelayLengthMinus1 = 0;
        if (timingInfoPresent) {
            br.skipBits(64); // num_units_in_display_tick(32), time_scale(32)
            if (br.getBit()) { // equal_picture_interval
                // uvlc(): leading zeros + 1 + value
                int lz = 0;
                while (!br.eof() && !br.getBit() && lz < 32) ++lz;
                if (lz < 32 && lz > 0) br.skipBits(static_cast<size_t>(lz));
            }
            decoderModelInfoPresent = br.getBit();
            if (decoderModelInfoPresent) {
                bufferDelayLengthMinus1 = br.readBits(5);
                br.skipBits(32); // num_units_in_decoding_tick
                br.skipBits(10); // buffer_removal_time_length_minus_1(5) + frame_presentation_time_length_minus_1(5)
            }
        }
        const bool initialDisplayDelayPresent = br.getBit();
        const uint32_t opCntMinus1 = br.readBits(5);
        for (uint32_t i = 0; i <= opCntMinus1; ++i) {
            if (br.eof()) return false;
            br.skipBits(12); // operating_point_idc
            const uint8_t lvl = static_cast<uint8_t>(br.readBits(5));
            uint8_t tier = 0;
            if (lvl > 7) tier = static_cast<uint8_t>(br.getBit() ? 1 : 0);
            if (i == 0) {
                out.seqLevelIdx0 = lvl;
                out.seqTier0 = tier;
            }
            if (decoderModelInfoPresent && br.getBit()) {
                br.skipBits(static_cast<size_t>(bufferDelayLengthMinus1 + 1) * 2 + 1);
            }
            if (initialDisplayDelayPresent && br.getBit()) {
                br.skipBits(4);
            }
        }
    }
    if (br.bitsLeft() < 8) return false;
    const uint32_t wBits = br.readBits(4) + 1u;
    const uint32_t hBits = br.readBits(4) + 1u;
    if (wBits > 16 || hBits > 16 || br.bitsLeft() < wBits + hBits) return false;
    out.width = br.readBits(static_cast<int>(wBits)) + 1u;
    out.height = br.readBits(static_cast<int>(hBits)) + 1u;
    if (out.width < 16 || out.height < 16 || out.width > 16384 || out.height > 16384) return false;
    return true;
}

// Build an ISO BMFF AV1CodecConfigurationRecord (av1C) from a complete
// Sequence Header OBU (with its OBU header + size).
inline bool buildAv1CodecConfigRecord(const uint8_t* seqObu, size_t seqObuLen,
                                      std::vector<uint8_t>& out, Av1SeqInfo* infoOut = nullptr) {
    out.clear();
    uint8_t obuType = 0;
    uint64_t totalBytes = 0;
    size_t payOff = 0;
    if (!parseAv1ObuHeader(seqObu, seqObuLen, obuType, totalBytes, payOff) || obuType != 1) {
        return false;
    }
    Av1SeqInfo info;
    if (!parseAv1SequenceHeader(seqObu + payOff, static_cast<size_t>(totalBytes) - payOff, info)) {
        return false;
    }
    if (infoOut) *infoOut = info;
    // av1C: marker(1)=1 | version(7)=1
    out.push_back(0x81u);
    out.push_back(static_cast<uint8_t>(((info.seqProfile & 0x07u) << 5) | (info.seqLevelIdx0 & 0x1Fu)));
    out.push_back(static_cast<uint8_t>(
        ((info.seqTier0 & 0x01u) << 7) |
        (info.highBitDepth ? 0x40u : 0x00u) |
        (info.twelveBit ? 0x20u : 0x00u) |
        (info.monochrome ? 0x10u : 0x00u) |
        (info.subsamplingX ? 0x08u : 0x00u) |
        (info.subsamplingY ? 0x04u : 0x00u) |
        (info.chromaSamplePosition & 0x03u)));
    out.push_back(0x00u); // reserved + initial_presentation_delay_present=0
    out.insert(out.end(), seqObu, seqObu + static_cast<size_t>(totalBytes));
    return true;
}

} // namespace carver
} // namespace byteback
