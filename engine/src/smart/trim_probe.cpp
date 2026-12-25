#include "smart/trim_probe.h"
#include "fs/partition_scanner.h"
#include "fs/unallocated_map.h"
#include "math/entropy_calculator.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winioctl.h>
#include <ntddscsi.h>
#elif defined(__linux__)
#include "io/volume_mapper_posix.h"
#include <fstream>
#endif

namespace byteback {

namespace {

constexpr uint32_t kProbeBlockSize = 4096u;
constexpr uint64_t kFallbackEdgeMarginBytes = 1024ull * 1024ull; // 1 MiB

void copySummary(char (&dst)[256], const char* msg) {
    if (!msg) {
        dst[0] = '\0';
        return;
    }
    std::snprintf(dst, sizeof(dst), "%s", msg);
}

#ifdef _WIN32

bool queryWinDeviceProperty(HANDLE hDevice, uint8_t& busTypeOut, bool& removableOut) {
    STORAGE_PROPERTY_QUERY query{};
    query.PropertyId = StorageDeviceProperty;
    query.QueryType = PropertyStandardQuery;
    std::vector<uint8_t> buffer(4096, 0);
    DWORD returned = 0;
    if (!DeviceIoControl(hDevice, IOCTL_STORAGE_QUERY_PROPERTY,
                         &query, sizeof(query),
                         buffer.data(), static_cast<DWORD>(buffer.size()),
                         &returned, nullptr)) {
        return false;
    }
    if (returned < sizeof(STORAGE_DEVICE_DESCRIPTOR)) return false;
    const auto* desc = reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(buffer.data());
    busTypeOut = static_cast<uint8_t>(desc->BusType);
    removableOut = (desc->RemovableMedia != 0) || (desc->BusType == BusTypeUsb);
    return true;
}

int queryWinSeekPenaltyIsSsd(HANDLE hDevice, bool removable) {
    STORAGE_PROPERTY_QUERY query{};
    query.PropertyId = StorageDeviceSeekPenaltyProperty;
    query.QueryType = PropertyStandardQuery;
    DEVICE_SEEK_PENALTY_DESCRIPTOR desc{};
    DWORD returned = 0;
    const BOOL ok = DeviceIoControl(hDevice, IOCTL_STORAGE_QUERY_PROPERTY,
                                    &query, sizeof(query),
                                    &desc, sizeof(desc),
                                    &returned, nullptr);
    if (!ok || returned < sizeof(desc) || desc.Version < sizeof(desc)) return -1;
    if (desc.IncursSeekPenalty > 1) return -1;
    if (desc.IncursSeekPenalty == 0) return 1;
    return removable ? -1 : 0;
}

int queryWinTrimEnabled(HANDLE hDevice) {
    STORAGE_PROPERTY_QUERY query{};
    query.PropertyId = StorageDeviceTrimProperty;
    query.QueryType = PropertyStandardQuery;
    DEVICE_TRIM_DESCRIPTOR desc{};
    DWORD returned = 0;
    const BOOL ok = DeviceIoControl(hDevice, IOCTL_STORAGE_QUERY_PROPERTY,
                                    &query, sizeof(query),
                                    &desc, sizeof(desc),
                                    &returned, nullptr);
    if (!ok || returned < sizeof(desc) || desc.Version < sizeof(desc)) return -1;
    return desc.TrimEnabled ? 1 : 0;
}

bool queryWinNvmeIdentifyNsWithProperty(HANDLE hDevice,
                                        STORAGE_PROPERTY_ID propertyId,
                                        DWORD nsid,
                                        uint8_t nsOut[4096]) {
    const size_t protoOff = FIELD_OFFSET(STORAGE_PROPERTY_QUERY, AdditionalParameters);
    const size_t dataBase = FIELD_OFFSET(STORAGE_PROTOCOL_DATA_DESCRIPTOR, ProtocolSpecificData);
    const size_t headerBase = std::max<size_t>(protoOff, dataBase);
    const size_t bufSize = headerBase + sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA) + 4096u;
    std::vector<uint8_t> buf(bufSize, 0);

    auto* query = reinterpret_cast<STORAGE_PROPERTY_QUERY*>(buf.data());
    query->PropertyId = propertyId;
    query->QueryType = PropertyStandardQuery;

    auto* protocol = reinterpret_cast<STORAGE_PROTOCOL_SPECIFIC_DATA*>(buf.data() + protoOff);
    protocol->ProtocolType = ProtocolTypeNvme;
    protocol->DataType = NVMeDataTypeIdentify;
    protocol->ProtocolDataRequestValue = 0; // NVME_IDENTIFY_CNS_SPECIFIC_NAMESPACE (CNS 0x00)
    protocol->ProtocolDataRequestSubValue = nsid;
    protocol->ProtocolDataOffset = sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA);
    protocol->ProtocolDataLength = 4096u;

    DWORD returned = 0;
    if (!DeviceIoControl(hDevice, IOCTL_STORAGE_QUERY_PROPERTY,
                         buf.data(), static_cast<DWORD>(buf.size()),
                         buf.data(), static_cast<DWORD>(buf.size()),
                         &returned, nullptr)) {
        return false;
    }

    if (returned < dataBase + sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA)) return false;
    const auto* desc = reinterpret_cast<const STORAGE_PROTOCOL_DATA_DESCRIPTOR*>(buf.data());
    if (desc->ProtocolSpecificData.ProtocolType != ProtocolTypeNvme) return false;
    if (desc->ProtocolSpecificData.ProtocolDataLength < 4096u) return false;
    const size_t nsOff = dataBase + desc->ProtocolSpecificData.ProtocolDataOffset;
    if (nsOff > buf.size() || 4096u > buf.size() - nsOff) return false;
    if (nsOff + 4096u > returned) return false;

    const uint8_t* nsData = buf.data() + nsOff;
    // Active NVMe namespaces always have a non-zero NSZE (bytes 0..7); an
    // inactive/dummy zero buffer must not be misread as valid DLFEAT=0.
    bool nonZeroNsze = false;
    for (size_t i = 0; i < 8; ++i) {
        if (nsData[i] != 0) {
            nonZeroNsze = true;
            break;
        }
    }
    if (!nonZeroNsze) return false;

    std::memcpy(nsOut, nsData, 4096u);
    return true;
}

bool queryWinNvmeIdentifyNamespace(HANDLE hDevice, uint8_t nsOut[4096]) {
    if (queryWinNvmeIdentifyNsWithProperty(hDevice, StorageAdapterProtocolSpecificProperty, 1u, nsOut)) {
        return true;
    }
    if (queryWinNvmeIdentifyNsWithProperty(hDevice, StorageDeviceProtocolSpecificProperty, 1u, nsOut)) {
        return true;
    }
    return queryWinNvmeIdentifyNsWithProperty(hDevice, StorageDeviceProtocolSpecificProperty, 0u, nsOut);
}

bool isNonTrivialIdentifyBlock(const uint8_t data[512]) {
    bool allZero = true;
    bool allFf = true;
    for (size_t i = 0; i < 512; ++i) {
        if (data[i] != 0x00) allZero = false;
        if (data[i] != 0xFF) allFf = false;
        if (!allZero && !allFf) return true;
    }
    return false;
}

bool queryWinAtaIdentifyOnHandle(HANDLE hDevice, uint16_t wordsOut[256]) {
    // 1. Primary path: IOCTL_ATA_PASS_THROUGH with IDENTIFY DEVICE (0xEC)
    {
        std::vector<uint8_t> buf(sizeof(ATA_PASS_THROUGH_EX) + 512u, 0);
        auto* apt = reinterpret_cast<ATA_PASS_THROUGH_EX*>(buf.data());
        apt->Length = sizeof(ATA_PASS_THROUGH_EX);
        apt->AtaFlags = ATA_FLAGS_DATA_IN;
        apt->DataTransferLength = 512u;
        apt->TimeOutValue = 3u;
        apt->DataBufferOffset = sizeof(ATA_PASS_THROUGH_EX);
        apt->CurrentTaskFile[6] = 0xECu; // ATA IDENTIFY DEVICE

        DWORD returned = 0;
        if (DeviceIoControl(hDevice, IOCTL_ATA_PASS_THROUGH,
                            buf.data(), static_cast<DWORD>(buf.size()),
                            buf.data(), static_cast<DWORD>(buf.size()),
                            &returned, nullptr)) {
            const uint8_t statusReg = apt->CurrentTaskFile[6];
            const bool ataError = (statusReg & 0x01u) != 0;
            const uint8_t* idBytes = buf.data() + sizeof(ATA_PASS_THROUGH_EX);
            if (!ataError && returned >= sizeof(ATA_PASS_THROUGH_EX) + 512u &&
                isNonTrivialIdentifyBlock(idBytes)) {
                for (size_t i = 0; i < 256; ++i) {
                    wordsOut[i] = static_cast<uint16_t>(idBytes[i * 2]) |
                                  static_cast<uint16_t>(static_cast<uint16_t>(idBytes[i * 2 + 1]) << 8);
                }
                return true;
            }
        }
    }

    // 2. Fallback path: SMART_RCV_DRIVE_DATA with ID_CMD (0xEC)
    {
        SENDCMDINPARAMS cmdIn{};
        cmdIn.cBufferSize = IDENTIFY_BUFFER_SIZE;
        cmdIn.irDriveRegs.bCommandReg = 0xECu;
        std::vector<uint8_t> buf(sizeof(SENDCMDOUTPARAMS) + IDENTIFY_BUFFER_SIZE, 0);
        DWORD returned = 0;
        if (DeviceIoControl(hDevice, SMART_RCV_DRIVE_DATA,
                            &cmdIn, sizeof(SENDCMDINPARAMS),
                            buf.data(), static_cast<DWORD>(buf.size()),
                            &returned, nullptr)) {
            const auto* pOut = reinterpret_cast<const SENDCMDOUTPARAMS*>(buf.data());
            if (returned >= offsetof(SENDCMDOUTPARAMS, bBuffer) + 512u &&
                pOut->DriverStatus.bDriverError == 0 &&
                isNonTrivialIdentifyBlock(pOut->bBuffer)) {
                const uint8_t* idBytes = pOut->bBuffer;
                for (size_t i = 0; i < 256; ++i) {
                    wordsOut[i] = static_cast<uint16_t>(idBytes[i * 2]) |
                                  static_cast<uint16_t>(static_cast<uint16_t>(idBytes[i * 2 + 1]) << 8);
                }
                return true;
            }
        }
    }

    return false;
}

#else

#ifdef __linux__
bool readSysfsLine(const std::string& path, std::string& out) {
    std::ifstream in(path);
    if (!in.is_open()) return false;
    if (!std::getline(in, out)) return false;
    while (!out.empty() && (out.back() == '\r' || out.back() == '\n' || out.back() == ' ')) {
        out.pop_back();
    }
    return !out.empty();
}

bool parseSysfsUint64(const std::string& s, uint64_t& valueOut) {
    if (s.empty()) return false;
    uint64_t val = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        const uint64_t digit = static_cast<uint64_t>(c - '0');
        if (val > (UINT64_MAX - digit) / 10ull) return false;
        val = val * 10ull + digit;
    }
    valueOut = val;
    return true;
}
#endif

#endif

struct BlockSpan {
    uint64_t startByte = 0;
    uint64_t blockCount = 0;
};

void assignVerdictAndSummary(bb_trim_probe_info& out) {
    if (out.sampled_blocks == 0) {
        out.verdict = BB_TRIM_VERDICT_UNKNOWN;
        copySummary(out.summary,
                    "Unable to inspect free space on this drive. Start with Quick Search, "
                    "or try Deep Search if needed.");
        return;
    }

    const bool solidStateHint = (out.is_ssd == 1 || out.dzat == 1 || out.trim_supported == 1);

    if (out.zero_ratio >= 0.98) {
        out.verdict = BB_TRIM_VERDICT_TRIMMED_ZEROED;
        if (solidStateHint) {
            copySummary(out.summary,
                        "Free space on this solid-state drive appears cleared to empty zeros. "
                        "Start with Quick Search first - Deep Search is unlikely to find extra deleted files.");
        } else {
            copySummary(out.summary,
                        "Free space on this drive is almost completely empty. "
                        "Start with Quick Search first - Deep Search may find very little in empty space.");
        }
        return;
    }

    if (out.zero_ratio <= 0.70) {
        out.verdict = BB_TRIM_VERDICT_NOT_TRIMMED;
        if (solidStateHint) {
            copySummary(out.summary,
                        "Good news: surviving data was found in free space on this solid-state drive "
                        "(for example, an external enclosure did not clear it). Deep Search is recommended.");
        } else {
            copySummary(out.summary,
                        "Surviving data was found in free space on this drive. "
                        "Deep Search is recommended to recover older deleted files.");
        }
        return;
    }

    out.verdict = BB_TRIM_VERDICT_PARTIAL_TRIM;
    if (solidStateHint) {
        copySummary(out.summary,
                    "Some free space on this solid-state drive has been cleared, while pockets of "
                    "older data remain. Try Quick Search first, then Deep Search if needed.");
    } else {
        copySummary(out.summary,
                    "Most free space on this drive is empty, with some pockets of older data remaining. "
                    "Try Quick Search first, then Deep Search if needed.");
    }
}

} // namespace

void decodeAtaIdentifyTrimFlags(const uint16_t words[256],
                                int& trimSupported, int& drat, int& dzat) {
    if (!words) {
        trimSupported = -1;
        drat = -1;
        dzat = -1;
        return;
    }
    // ATA/ACS-4 IDENTIFY DEVICE:
    //   Word 169 bit 0  (0x0001): DATA SET MANAGEMENT (TRIM) supported
    //   Word 69  bit 14 (0x4000): DRAT (Deterministic Read After TRIM)
    //   Word 69  bit 5  (0x0020): RZAT/DZAT (Deterministic Read Zeroes After TRIM;
    //                             valid only when TRIM and DRAT are supported)
    trimSupported = (words[169] & 0x0001u) ? 1 : 0;
    if (trimSupported == 1) {
        drat = (words[69] & 0x4000u) ? 1 : 0;
        dzat = (drat == 1 && (words[69] & 0x0020u)) ? 1 : 0;
    } else {
        drat = 0;
        dzat = 0;
    }
}

void decodeNvmeIdentifyNsDlfeat(const uint8_t nsIdentify[4096],
                                int& dlfeatBits, int& drat, int& dzat) {
    if (!nsIdentify) {
        dlfeatBits = -1;
        drat = -1;
        dzat = -1;
        return;
    }
    // NVMe Base Specification Identify Namespace (CNS 0x00), byte 33 (DLFEAT) bits 2:0:
    //   000b: not reported
    //   001b: all bytes read from deallocated logical blocks are 0x00 (DRAT=1, DZAT=1)
    //   010b: all bytes read from deallocated logical blocks are 0xFF (DRAT=1, DZAT=0)
    //   011b..111b: reserved
    const int bits = static_cast<int>(nsIdentify[33] & 0x07u);
    dlfeatBits = bits;
    if (bits == 1) {
        drat = 1;
        dzat = 1;
    } else if (bits == 2) {
        drat = 1;
        dzat = 0;
    } else {
        drat = -1;
        dzat = -1;
    }
}

HardwareTrimFlags queryHardwareTrimFlags(int driveIndex) {
    HardwareTrimFlags hw{};
    if (driveIndex < 0) return hw;
    if (driveIndex >= 1000) {
        // Optical media convention (CdRom): not SSD, no TRIM.
        hw.isSsd = 0;
        hw.trimSupported = 0;
        hw.drat = 0;
        hw.dzat = 0;
        return hw;
    }

#ifdef _WIN32
    const std::wstring path = L"\\\\.\\PhysicalDrive" + std::to_wstring(driveIndex);

    // Phase 1: zero-access metadata handle (works without elevation).
    uint8_t busType = static_cast<uint8_t>(BusTypeUnknown);
    bool removable = false;
    HANDLE hMeta = CreateFileW(path.c_str(), 0,
                               FILE_SHARE_READ | FILE_SHARE_WRITE,
                               nullptr, OPEN_EXISTING, 0, nullptr);
    if (hMeta != INVALID_HANDLE_VALUE) {
        queryWinDeviceProperty(hMeta, busType, removable);
        hw.isSsd = queryWinSeekPenaltyIsSsd(hMeta, removable);
        hw.trimSupported = queryWinTrimEnabled(hMeta);
        CloseHandle(hMeta);
    }

    // Phase 2: read-only handle for NVMe Identify Namespace (CNS 0x00, NSID 1).
    bool gotNvme = false;
    HANDLE hRead = CreateFileW(path.c_str(), GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE,
                               nullptr, OPEN_EXISTING, 0, nullptr);
    if (hRead != INVALID_HANDLE_VALUE) {
        if (hw.isSsd < 0 || hw.trimSupported < 0) {
            queryWinDeviceProperty(hRead, busType, removable);
            if (hw.isSsd < 0) hw.isSsd = queryWinSeekPenaltyIsSsd(hRead, removable);
            if (hw.trimSupported < 0) hw.trimSupported = queryWinTrimEnabled(hRead);
        }

        const bool tryNvme = (busType == static_cast<uint8_t>(BusTypeNvme)) ||
                             (busType == static_cast<uint8_t>(BusTypeUnknown)) ||
                             (busType == static_cast<uint8_t>(BusTypeScsi)) ||
                             (busType == static_cast<uint8_t>(BusTypeRAID));
        if (tryNvme) {
            uint8_t nsIdentify[4096]{};
            if (queryWinNvmeIdentifyNamespace(hRead, nsIdentify)) {
                decodeNvmeIdentifyNsDlfeat(nsIdentify, hw.nvmeDlfeat, hw.drat, hw.dzat);
                if (hw.isSsd < 0) hw.isSsd = 1;
                gotNvme = true;
            }
        }

        // Phase 3a: try ATA IDENTIFY DEVICE (0xEC) on the read-only handle first.
        bool gotAta = false;
        uint16_t ataWords[256]{};
        if (!gotNvme) {
            gotAta = queryWinAtaIdentifyOnHandle(hRead, ataWords);
        }
        CloseHandle(hRead);

        // Phase 3b: IOCTL_ATA_PASS_THROUGH requires FILE_WRITE_ACCESS in the
        // Windows IOCTL control code even for read-only command 0xEC; try a
        // short-lived handle only when Phase 3a did not succeed.
        if (!gotNvme && !gotAta) {
            HANDLE hAta = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE,
                                      FILE_SHARE_READ | FILE_SHARE_WRITE,
                                      nullptr, OPEN_EXISTING, 0, nullptr);
            if (hAta != INVALID_HANDLE_VALUE) {
                gotAta = queryWinAtaIdentifyOnHandle(hAta, ataWords);
                CloseHandle(hAta);
            }
        }

        if (gotAta) {
            int ataTrim = -1;
            decodeAtaIdentifyTrimFlags(ataWords, ataTrim, hw.drat, hw.dzat);
            if (hw.trimSupported < 0) hw.trimSupported = ataTrim;
            if (hw.isSsd < 0) {
                // ATA IDENTIFY Word 217: Nominal Media Rotation Rate
                //   0x0001 = non-rotating media (SSD); 0x0401..0xFFFE = RPM (HDD).
                if (ataWords[217] == 0x0001u) {
                    hw.isSsd = 1;
                } else if (ataWords[217] >= 0x0401u && ataWords[217] <= 0xFFFEu) {
                    hw.isSsd = removable ? -1 : 0;
                }
            }
        }
    }
#elif defined(__linux__)
    const auto names = byteback::posixmap::blockDeviceNames();
    if (static_cast<size_t>(driveIndex) < names.size()) {
        const std::string base = "/sys/block/" + names[static_cast<size_t>(driveIndex)];
        std::string removableVal;
        const bool removable = readSysfsLine(base + "/removable", removableVal) && (removableVal == "1");

        std::string rotVal;
        if (readSysfsLine(base + "/queue/rotational", rotVal)) {
            if (rotVal == "0") hw.isSsd = 1;
            else if (rotVal == "1") hw.isSsd = removable ? -1 : 0;
        }

        std::string discardMaxStr;
        uint64_t discardMaxBytes = 0;
        if (readSysfsLine(base + "/queue/discard_max_bytes", discardMaxStr) &&
            parseSysfsUint64(discardMaxStr, discardMaxBytes)) {
            hw.trimSupported = (discardMaxBytes > 0) ? 1 : 0;
        }

        std::string discardZeroStr;
        if (readSysfsLine(base + "/queue/discard_zeroes_data", discardZeroStr)) {
            if (discardZeroStr == "1") {
                hw.drat = 1;
                hw.dzat = 1;
            } else if (discardZeroStr == "0") {
                hw.dzat = 0;
            }
        }
    }
#endif

    return hw;
}

bb_trim_probe_info probeDiskTrimStatus(DiskReader& reader,
                                       const HardwareTrimFlags& hw,
                                       const TrimProbeOptions& opts) {
    bb_trim_probe_info out{};
    out.valid = 0;
    out.is_ssd = hw.isSsd;
    out.trim_supported = hw.trimSupported;
    out.drat = hw.drat;
    out.dzat = hw.dzat;
    out.nvme_dlfeat = hw.nvmeDlfeat;
    out.verdict = BB_TRIM_VERDICT_UNKNOWN;

    const auto startTime = std::chrono::steady_clock::now();
    const uint32_t budgetMs = opts.timeBudgetMs > 0 ? opts.timeBudgetMs : 500u;
    const uint32_t maxSamples = opts.maxSampleBlocks > 0 ? opts.maxSampleBlocks : 256u;

    auto elapsedMsNow = [&]() -> int64_t {
        return std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now() - startTime).count();
    };

    if (!reader.isOpen() && !reader.hasRaidBackend()) {
        copySummary(out.summary,
                    "Unable to open this drive to check free space.");
        return out;
    }

    out.valid = 1;
    const uint64_t diskSize = reader.getDiskSize();
    const uint32_t sectorSize = reader.getSectorSize() ? reader.getSectorSize() : 512u;
    if (diskSize < kProbeBlockSize) {
        out.elapsed_ms = static_cast<uint32_t>(
            std::clamp<int64_t>(elapsedMsNow(), 0, static_cast<int64_t>(budgetMs)));
        assignVerdictAndSummary(out);
        return out;
    }

    // 1. Discover partitions and gather filesystem unallocated ranges.
    PartitionScanner scanner(&reader);
    std::vector<PartitionInfo> parts = scanner.parseTables();
    if (parts.empty()) {
        PartitionInfo whole;
        whole.startSector = 0;
        whole.sizeInSectors = diskSize / sectorSize;
        parts.push_back(whole);
    }

    std::vector<SectorRange> unallocRanges;
    for (const auto& part : parts) {
        if (elapsedMsNow() >= static_cast<int64_t>(budgetMs)) break;
        if (part.sizeInSectors == 0) continue;
        if (part.startSector > UINT64_MAX / sectorSize) continue;
        const uint64_t offsetBytes = part.startSector * sectorSize;
        if (offsetBytes >= diskSize) continue;
        const uint64_t maxPartBytes = diskSize - offsetBytes;
        const uint64_t sizeBytes = (part.sizeInSectors <= maxPartBytes / sectorSize)
                                       ? (part.sizeInSectors * sectorSize)
                                       : maxPartBytes;
        const VolumeFsKind kind = probeVolumeAt(reader, offsetBytes, sectorSize);
        auto partRanges = buildUnallocatedRanges(reader, kind, offsetBytes, sizeBytes);
        unallocRanges.insert(unallocRanges.end(), partRanges.begin(), partRanges.end());
    }
    mergeSectorRanges(unallocRanges);

    // 2. Convert unallocated sector ranges into aligned 4 KiB block spans.
    //    If unallocated ranges are empty (unknown/unsupported/raw FS), fall
    //    back to the drive span excluding the first and last 1 MiB.
    std::vector<BlockSpan> spans;
    uint64_t totalBlocks = 0;

    auto appendByteSpan = [&](uint64_t rawStart, uint64_t rawEnd) {
        if (rawStart >= diskSize) return;
        const uint64_t clampedEnd = std::min<uint64_t>(rawEnd, diskSize);
        if (clampedEnd <= rawStart) return;
        const uint64_t alignedStart =
            ((rawStart + sectorSize - 1u) / sectorSize) * static_cast<uint64_t>(sectorSize);
        const uint64_t alignedEnd =
            (clampedEnd / sectorSize) * static_cast<uint64_t>(sectorSize);
        if (alignedEnd <= alignedStart) return;
        const uint64_t count = (alignedEnd - alignedStart) / kProbeBlockSize;
        if (count == 0) return;
        spans.push_back({alignedStart, count});
        totalBlocks += count;
    };

    if (!unallocRanges.empty()) {
        for (const auto& r : unallocRanges) {
            if (r.count == 0 || r.start > UINT64_MAX / sectorSize) continue;
            const uint64_t startByte = r.start * sectorSize;
            const uint64_t lenBytes =
                (r.count <= (UINT64_MAX - startByte) / sectorSize)
                    ? (r.count * sectorSize)
                    : (diskSize - std::min<uint64_t>(startByte, diskSize));
            appendByteSpan(startByte, startByte + lenBytes);
        }
    } else {
        uint64_t spanStart = 0;
        uint64_t spanEnd = diskSize;
        if (diskSize > 2ull * kFallbackEdgeMarginBytes + kProbeBlockSize) {
            spanStart = kFallbackEdgeMarginBytes;
            spanEnd = diskSize - kFallbackEdgeMarginBytes;
        }
        appendByteSpan(spanStart, spanEnd);
    }

    // 3. Stratified uniform sampling of up to maxSamples 4 KiB blocks within
    //    the hard wall-clock budget.
    if (totalBlocks > 0) {
        const uint64_t targetSamples = std::min<uint64_t>(maxSamples, totalBlocks);
        const uint64_t q = totalBlocks / targetSamples;
        const uint64_t rem = totalBlocks % targetSamples;

        std::array<uint8_t, kProbeBlockSize> blockBuf{};
        size_t spanIdx = 0;
        uint64_t spanBaseBlock = 0;
        double entropySum = 0.0;

        for (uint64_t i = 0; i < targetSamples; ++i) {
            if (elapsedMsNow() >= static_cast<int64_t>(budgetMs)) break;

            uint64_t blockIndex = 0;
            if (targetSamples == totalBlocks) {
                blockIndex = i;
            } else {
                // Midpoint of stratum i, overflow-free and strictly ascending.
                blockIndex = i * q + (i * rem) / targetSamples + (q / 2u);
                if (blockIndex >= totalBlocks) blockIndex = totalBlocks - 1u;
            }

            while (spanIdx + 1u < spans.size() &&
                   blockIndex >= spanBaseBlock + spans[spanIdx].blockCount) {
                spanBaseBlock += spans[spanIdx].blockCount;
                ++spanIdx;
            }
            const uint64_t offsetInSpan = blockIndex - spanBaseBlock;
            if (offsetInSpan >= spans[spanIdx].blockCount) continue;
            const uint64_t blockOffset =
                spans[spanIdx].startByte + offsetInSpan * static_cast<uint64_t>(kProbeBlockSize);

            const ReadResult res =
                (blockOffset % sectorSize == 0 && kProbeBlockSize % sectorSize == 0)
                    ? reader.readSectors(blockOffset, kProbeBlockSize, blockBuf.data())
                    : reader.readBytes(blockOffset, kProbeBlockSize, blockBuf.data());
            if (!readComplete(res, kProbeBlockSize)) {
                // Never treat a failed or zero-padded bad read as TRIMmed zeros.
                continue;
            }

            bool allZero = true;
            bool allFf = true;
            for (size_t b = 0; b < kProbeBlockSize; ++b) {
                const uint8_t v = blockBuf[b];
                if (v != 0x00u) allZero = false;
                if (v != 0xFFu) allFf = false;
                if (!allZero && !allFf) break;
            }

            ++out.sampled_blocks;
            if (allZero) {
                ++out.zero_blocks;
            } else if (allFf) {
                ++out.ff_blocks;
            } else {
                ++out.nonzero_data_blocks;
                entropySum += byteback::math::calculateEntropy(blockBuf.data(), kProbeBlockSize);
            }
        }

        if (out.sampled_blocks > 0) {
            out.zero_ratio = static_cast<double>(out.zero_blocks + out.ff_blocks) /
                             static_cast<double>(out.sampled_blocks);
        }
        if (out.nonzero_data_blocks > 0) {
            out.mean_entropy = entropySum / static_cast<double>(out.nonzero_data_blocks);
        }
    }

    out.elapsed_ms = static_cast<uint32_t>(
        std::clamp<int64_t>(elapsedMsNow(), 0, static_cast<int64_t>(budgetMs)));
    assignVerdictAndSummary(out);
    return out;
}

} // namespace byteback
