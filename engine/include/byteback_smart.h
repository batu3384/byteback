#pragma once

#include <string>
#include <cstddef>
#include <cstdint>
#include <vector>

// windows.h is deliberately NOT included here: its kernel32 declarations
// (GetVersion et al.) collide with same-named NAPI bridge functions in
// translation units that include both. The private helpers take the handle
// as void* and cast to HANDLE inside smart_monitor.cpp.

namespace byteback {

constexpr size_t kMaxAtaSmartAttributes = 30;

enum class SmartHealthVerdict {
    Unknown = 0,
    Ok = 1,
    Warning = 2,
    Failing = 3
};

struct SmartAttribute {
    uint8_t id = 0;
    std::string name;
    uint8_t value = 0;
    uint8_t worst = 0;
    uint8_t threshold = 0;
    // ATA attribute status flags. Bit 0 is the pre-failure/advisory bit;
    // the remaining bits are preserved for expert consumers.
    uint16_t flags = 0;
    bool preFailure = false;
    // Low 48 bits of the vendor raw field, little-endian as on disk.
    uint64_t rawValue = 0;
};

struct SmartStatus {
    std::string driveModel;
    std::string healthScore; // legacy "Good", "Warning", "Bad" form of healthVerdict
    int temperatureC = 0;
    int powerOnHours = 0;
    int reallocatedSectors = 0;
    int pendingSectors = 0;
    bool isValid = false;
    SmartHealthVerdict healthVerdict = SmartHealthVerdict::Unknown;
    std::vector<SmartAttribute> attributes;

    // --- NVMe Health Info Log (Log ID 0x02) fields; ATA drives leave these
    // at their defaults. ---
    bool isNvme = false;
    // 0..100+% of rated endurance consumed (NVMe Percentage Used).
    int percentageUsed = -1;
    // Available spare as % of capacity; -1 when not reported.
    int availableSpare = -1;
    int availableSpareThreshold = -1;
    // Bitmap: bit0 spare below threshold, bit1 temperature outside threshold,
    // bit2 reliability degraded, bit3 media readonly, bit4 volatile backup failed,
    // bit5 persistent memory readonly or unreliable.
    uint8_t criticalWarning = 0;
    uint64_t unsafeShutdowns = 0;
    uint64_t mediaErrors = 0;
    // Total bytes written (ATA: from host-writes attribute when available;
    // NVMe: Data Units Written * 512000).
    uint64_t totalBytesWritten = 0;

    // Rotational-media detection via StorageDeviceSeekPenaltyProperty.
    // SSDs with TRIM make deleted-file recovery largely impossible once
    // garbage collection runs — the UI must warn about this honestly.
    bool isSsd = false;
    // True when the drive reports no seek penalty (rotational = false).
    bool seekPenaltyKnown = false;
};

// ATA ACS / Backblaze triage: pre-fail counters 0x05 (reallocated) and
// 0xC5 (pending). Any pending+realloc together is Bad; either alone is
// Warning. No Weibull, no uncalibrated eta/beta.
// Deep/carve without allowSsdDeepScan: known SSD, invalid SMART, or no
// seek-penalty bit. Unread SMART is not "not an SSD".
inline bool smartNeedsTrimAck(const SmartStatus& st) {
    return st.isSsd || !st.isValid || !st.seekPenaltyKnown;
}

inline const char* ataHealthFromDefects(int reallocatedSectors, int pendingSectors) {
    if (reallocatedSectors < 0) reallocatedSectors = 0;
    if (pendingSectors < 0) pendingSectors = 0;
    if (reallocatedSectors > 0 && pendingSectors > 0) return "Bad";
    if (reallocatedSectors > 0 || pendingSectors > 0) return "Warning";
    return "Good";
}

// Platform-independent ATA SMART decoding. values is the 512-byte SMART READ
// DATA sector; thresholds, when present, is the SMART READ THRESHOLDS sector.
// Truncated input still yields every complete attribute entry.
std::vector<SmartAttribute> parseAtaSmartAttributes(
    const uint8_t* values, size_t valuesLen,
    const uint8_t* thresholds = nullptr, size_t thresholdsLen = 0);

// Copies the full-table fields used by the legacy summary members
// (reallocated/pending sectors, temperature, power-on hours, host writes).
void applyAtaSmartAttributes(SmartStatus& status);

SmartHealthVerdict evaluateSmartHealth(const SmartStatus& status);
void finalizeSmartHealth(SmartStatus& status);

class SmartMonitor {
public:
    SmartMonitor();
    ~SmartMonitor();

    // Retrieves SMART/health data for a given drive index. Dispatches to the
    // NVMe health-log path or the ATA SMART path depending on bus type.
    SmartStatus getSmartStatus(int driveIndex);

private:
    // All helpers take the raw device handle as void* (see the windows.h note
    // above) and cast internally.
    bool queryDescriptor(void* hDevice, std::string& modelOut, uint8_t& busTypeOut);
    bool querySeekPenalty(void* hDevice, bool& incursSeekPenaltyOut);
    bool queryNvmeHealth(void* hDevice, SmartStatus& status);
    bool queryAtaSmart(void* hDevice, SmartStatus& status, std::string& modelOut);
};

} // namespace byteback
