// smart_data.cpp — platform-independent ATA SMART table decoding and the
// shared health verdict. The wire layout is the SFF-8035/ATA8-ACS vendor
// attribute table: 30 entries of 12 bytes starting at byte 2.
#include "byteback_smart.h"

#include <algorithm>
#include <climits>

namespace byteback {

namespace {

const char* ataAttributeName(uint8_t id) {
    // Smartmontools' default names. Attribute assignment outside this common
    // set is vendor-specific, so unknown IDs are labeled rather than guessed.
    switch (id) {
        case 1: return "Raw_Read_Error_Rate";
        case 2: return "Throughput_Performance";
        case 3: return "Spin_Up_Time";
        case 4: return "Start_Stop_Count";
        case 5: return "Reallocated_Sector_Ct";
        case 6: return "Read_Channel_Margin";
        case 7: return "Seek_Error_Rate";
        case 8: return "Seek_Time_Performance";
        case 9: return "Power_On_Hours";
        case 10: return "Spin_Retry_Count";
        case 11: return "Calibration_Retry_Count";
        case 12: return "Power_Cycle_Count";
        case 13: return "Read_Soft_Error_Rate";
        case 22: return "Helium_Level";
        case 23: return "Helium_Condition_Lower";
        case 24: return "Helium_Condition_Upper";
        case 175: return "Program_Fail_Count_Chip";
        case 176: return "Erase_Fail_Count_Chip";
        case 177: return "Wear_Leveling_Count";
        case 178: return "Used_Rsvd_Blk_Cnt_Chip";
        case 179: return "Used_Rsvd_Blk_Cnt_Tot";
        case 180: return "Unused_Rsvd_Blk_Cnt_Tot";
        case 181: return "Program_Fail_Cnt_Total";
        case 182: return "Erase_Fail_Count_Total";
        case 183: return "Runtime_Bad_Block";
        case 184: return "End-to-End_Error";
        case 187: return "Reported_Uncorrect";
        case 188: return "Command_Timeout";
        case 189: return "High_Fly_Writes";
        case 190: return "Airflow_Temperature_Cel";
        case 191: return "G-Sense_Error_Rate";
        case 192: return "Power-Off_Retract_Count";
        case 193: return "Load_Cycle_Count";
        case 194: return "Temperature_Celsius";
        case 195: return "Hardware_ECC_Recovered";
        case 196: return "Reallocated_Event_Count";
        case 197: return "Current_Pending_Sector";
        case 198: return "Offline_Uncorrectable";
        case 199: return "UDMA_CRC_Error_Count";
        case 200: return "Multi_Zone_Error_Rate";
        case 201: return "Soft_Read_Error_Rate";
        case 202: return "Data_Address_Mark_Errs";
        case 203: return "Run_Out_Cancel";
        case 204: return "Soft_ECC_Correction";
        case 205: return "Thermal_Asperity_Rate";
        case 206: return "Flying_Height";
        case 207: return "Spin_High_Current";
        case 208: return "Spin_Buzz";
        case 209: return "Offline_Seek_Performnce";
        case 220: return "Disk_Shift";
        case 221: return "G-Sense_Error_Rate";
        case 222: return "Loaded_Hours";
        case 223: return "Load_Retry_Count";
        case 224: return "Load_Friction";
        case 225: return "Load_Cycle_Count";
        case 226: return "Load-in_Time";
        case 227: return "Torq-amp_Count";
        case 228: return "Power-off_Retract_Count";
        case 230: return "Head_Amplitude";
        case 231: return "Temperature_Celsius";
        case 232: return "Available_Reservd_Space";
        case 233: return "Media_Wearout_Indicator";
        case 240: return "Head_Flying_Hours";
        case 241: return "Total_LBAs_Written";
        case 242: return "Total_LBAs_Read";
        case 250: return "Read_Error_Retry_Rate";
        case 254: return "Free_Fall_Sensor";
        default: return "Unknown_Attribute";
    }
}

uint16_t readLe16(const uint8_t* p) {
    return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) |
                                 (static_cast<uint16_t>(p[1]) << 8));
}

uint64_t readLe48(const uint8_t* p) {
    uint64_t value = 0;
    for (int i = 5; i >= 0; --i) {
        value = (value << 8) | p[i];
    }
    return value;
}

size_t attributeEntryCount(size_t sectorLen) {
    if (sectorLen < 2) return 0;
    return std::min<size_t>(kMaxAtaSmartAttributes, (sectorLen - 2) / 12);
}

uint8_t thresholdForId(const uint8_t* thresholds, size_t thresholdsLen, uint8_t id) {
    if (!thresholds) return 0;
    const size_t count = attributeEntryCount(thresholdsLen);
    for (size_t i = 0; i < count; ++i) {
        const size_t off = 2 + i * 12;
        if (thresholds[off] == id) return thresholds[off + 1];
    }
    return 0;
}

int cappedInt(uint64_t value) {
    return value > static_cast<uint64_t>(INT_MAX) ? INT_MAX : static_cast<int>(value);
}

bool normalizedValueInUse(uint8_t value) {
    // SFF-8035: 00h, FEh and FFh are not valid normalized attribute values.
    return value != 0 && value != 254 && value != 255;
}

bool thresholdInUse(uint8_t threshold) {
    // 00h always passes; FEh and FFh mark the threshold entry as not in use.
    return threshold != 0 && threshold != 254 && threshold != 255;
}

} // namespace

std::vector<SmartAttribute> parseAtaSmartAttributes(
    const uint8_t* values, size_t valuesLen,
    const uint8_t* thresholds, size_t thresholdsLen) {
    std::vector<SmartAttribute> out;
    if (!values) return out;
    const size_t count = attributeEntryCount(valuesLen);
    out.reserve(count);
    for (size_t i = 0; i < count; ++i) {
        const size_t off = 2 + i * 12;
        const uint8_t id = values[off];
        if (id == 0) continue;

        SmartAttribute attr;
        attr.id = id;
        attr.name = ataAttributeName(id);
        attr.flags = readLe16(values + off + 1);
        attr.preFailure = (attr.flags & 0x0001) != 0;
        attr.value = values[off + 3];
        attr.worst = values[off + 4];
        attr.rawValue = readLe48(values + off + 5);
        attr.threshold = thresholdForId(thresholds, thresholdsLen, id);
        out.push_back(attr);
    }
    return out;
}

void applyAtaSmartAttributes(SmartStatus& status) {
    status.reallocatedSectors = 0;
    status.pendingSectors = 0;
    status.powerOnHours = 0;
    status.temperatureC = 0;
    status.totalBytesWritten = 0;

    for (const SmartAttribute& attr : status.attributes) {
        switch (attr.id) {
            case 0x05:
                status.reallocatedSectors = cappedInt(attr.rawValue);
                break;
            case 0x09:
                status.powerOnHours = cappedInt(attr.rawValue);
                break;
            case 0xC2:
                status.temperatureC = static_cast<int>(attr.rawValue & 0xFF);
                break;
            case 0xC5:
                status.pendingSectors = cappedInt(attr.rawValue);
                break;
            // 0xF1 Total Host Writes (in GB on most vendors; some use sectors).
            // Treated as GB — the dominant vendor convention.
            case 0xF1:
                status.totalBytesWritten = attr.rawValue > UINT64_MAX / 1000000000ull
                    ? UINT64_MAX : attr.rawValue * 1000000000ull;
                break;
            default:
                break;
        }
    }
}

SmartHealthVerdict evaluateSmartHealth(const SmartStatus& status) {
    if (!status.isValid) return SmartHealthVerdict::Unknown;

    if (status.isNvme) {
        if (status.criticalWarning != 0) return SmartHealthVerdict::Failing;
        if (status.availableSpare >= 0 && status.availableSpareThreshold >= 0 &&
            status.availableSpare <= status.availableSpareThreshold) {
            return SmartHealthVerdict::Failing;
        }
        if (status.percentageUsed >= 100 || status.mediaErrors > 0) {
            return SmartHealthVerdict::Warning;
        }
        return SmartHealthVerdict::Ok;
    }

    bool preFailureTrip = false;
    bool advisoryTrip = false;
    for (const SmartAttribute& attr : status.attributes) {
        if (!thresholdInUse(attr.threshold) || !normalizedValueInUse(attr.value)) continue;
        if (attr.value > attr.threshold) continue;
        if (attr.preFailure) preFailureTrip = true;
        else advisoryTrip = true;
    }
    if (preFailureTrip) return SmartHealthVerdict::Failing;

    const char* defectHealth = ataHealthFromDefects(status.reallocatedSectors, status.pendingSectors);
    if (std::string(defectHealth) == "Bad") return SmartHealthVerdict::Failing;
    if (advisoryTrip || std::string(defectHealth) == "Warning") return SmartHealthVerdict::Warning;
    return SmartHealthVerdict::Ok;
}

void finalizeSmartHealth(SmartStatus& status) {
    status.healthVerdict = evaluateSmartHealth(status);
    switch (status.healthVerdict) {
        case SmartHealthVerdict::Ok: status.healthScore = "Good"; break;
        case SmartHealthVerdict::Warning: status.healthScore = "Warning"; break;
        case SmartHealthVerdict::Failing: status.healthScore = "Bad"; break;
        case SmartHealthVerdict::Unknown: status.healthScore.clear(); break;
    }
}

} // namespace byteback
