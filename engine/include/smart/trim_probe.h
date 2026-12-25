#pragma once

#include "byteback_api.h"
#include "byteback_io.h"
#include <cstdint>

namespace byteback {

struct HardwareTrimFlags {
    int isSsd = -1;          // 1 SSD, 0 HDD, -1 unknown
    int trimSupported = -1;  // 1 supported/enabled, 0 no, -1 unknown
    int drat = -1;           // 1 deterministic read after TRIM, 0 no, -1 unknown
    int dzat = -1;           // 1 deterministic zeroes after TRIM, 0 no, -1 unknown
    int nvmeDlfeat = -1;     // raw NVMe DLFEAT bits 2:0 (0..7), -1 if not NVMe/unavailable
};

struct TrimProbeOptions {
    uint32_t maxSampleBlocks = 256; // stratified 4 KiB blocks to sample
    uint32_t timeBudgetMs = 500;    // hard wall-clock time budget in milliseconds
};

// Decode ATA/ACS-4 IDENTIFY DEVICE (256 little-endian 16-bit words, command 0xEC):
//   Word 169 bit 0  (0x0001): DATA SET MANAGEMENT (TRIM) supported
//   Word 69  bit 14 (0x4000): DRAT (Deterministic Read After TRIM)
//   Word 69  bit 5  (0x0020): RZAT/DZAT (Deterministic Read Zeroes After TRIM)
void decodeAtaIdentifyTrimFlags(const uint16_t words[256],
                                int& trimSupported, int& drat, int& dzat);

// Decode NVMe Base Specification Identify Namespace (CNS 0x00, 4096 bytes)
// byte 33 (DLFEAT) bits 2:0:
//   001b: deallocated logical blocks read as all 0x00 -> drat = 1, dzat = 1
//   010b: deallocated logical blocks read as all 0xFF -> drat = 1, dzat = 0
//   000b (or reserved 011b..111b): not reported       -> drat = -1, dzat = -1
void decodeNvmeIdentifyNsDlfeat(const uint8_t nsIdentify[4096],
                                int& dlfeatBits, int& drat, int& dzat);

// Query controller/OS TRIM, DRAT, DZAT, and NVMe DLFEAT flags for a 0-based
// physical drive index. Fails gracefully (unknown fields stay -1) on images,
// non-admin handles, or unsupported USB bridges.
HardwareTrimFlags queryHardwareTrimFlags(int driveIndex);

// Run the <= 500 ms stratified unallocated-space empirical probe over any open
// DiskReader (physical drive, disk image, RAID volume, or memory volume) and
// combine the observations with hardware flags into a bb_trim_probe_info.
bb_trim_probe_info probeDiskTrimStatus(DiskReader& reader,
                                       const HardwareTrimFlags& hw = {},
                                       const TrimProbeOptions& opts = {});

} // namespace byteback
