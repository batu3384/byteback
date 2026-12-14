#include "byteback_smart.h"
#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>

using byteback::ataHealthFromDefects;
using byteback::SmartHealthVerdict;
using byteback::smartNeedsTrimAck;
using byteback::SmartStatus;

namespace {

void putAtaAttribute(uint8_t (&values)[512], size_t slot, uint8_t id, uint16_t flags,
                     uint8_t value, uint8_t worst, uint64_t rawValue) {
    const size_t off = 2 + slot * 12;
    values[off] = id;
    values[off + 1] = static_cast<uint8_t>(flags & 0xFF);
    values[off + 2] = static_cast<uint8_t>((flags >> 8) & 0xFF);
    values[off + 3] = value;
    values[off + 4] = worst;
    for (size_t i = 0; i < 6; ++i) {
        values[off + 5 + i] = static_cast<uint8_t>((rawValue >> (i * 8)) & 0xFF);
    }
}

void putAtaThreshold(uint8_t (&thresholds)[512], size_t slot, uint8_t id, uint8_t threshold) {
    const size_t off = 2 + slot * 12;
    thresholds[off] = id;
    thresholds[off + 1] = threshold;
}

SmartStatus ataStatusFromTables(const uint8_t (&values)[512], const uint8_t (&thresholds)[512]) {
    SmartStatus st;
    st.isValid = true;
    st.attributes = byteback::parseAtaSmartAttributes(values, sizeof(values), thresholds, sizeof(thresholds));
    byteback::applyAtaSmartAttributes(st);
    byteback::finalizeSmartHealth(st);
    return st;
}

} // namespace

TEST(AtaHealth, AcsDefectTriage) {
    EXPECT_STREQ(ataHealthFromDefects(0, 0), "Good");
    EXPECT_STREQ(ataHealthFromDefects(1, 0), "Warning");
    EXPECT_STREQ(ataHealthFromDefects(0, 1), "Warning");
    EXPECT_STREQ(ataHealthFromDefects(4, 2), "Bad");
    EXPECT_STREQ(ataHealthFromDefects(-1, -8), "Good");
}

TEST(AtaHealth, ParsesFullAttributeTableAndThresholds) {
    uint8_t values[512]{};
    uint8_t thresholds[512]{};
    putAtaAttribute(values, 0, 0x05, 0x0001, 100, 92, 0x0000ABCDEF123456ull);
    putAtaAttribute(values, 1, 0xC5, 0x0000, 48, 40, 2);
    putAtaAttribute(values, 2, 0xC2, 0x0000, 70, 55, 31);
    putAtaThreshold(thresholds, 5, 0x05, 10);
    putAtaThreshold(thresholds, 2, 0xC5, 50);
    putAtaThreshold(thresholds, 7, 0xC2, 30);

    const auto attrs = byteback::parseAtaSmartAttributes(values, sizeof(values), thresholds, sizeof(thresholds));
    ASSERT_EQ(attrs.size(), 3u);

    EXPECT_EQ(attrs[0].id, 0x05);
    EXPECT_EQ(attrs[0].name, "Reallocated_Sector_Ct");
    EXPECT_EQ(attrs[0].value, 100);
    EXPECT_EQ(attrs[0].worst, 92);
    EXPECT_EQ(attrs[0].threshold, 10);
    EXPECT_EQ(attrs[0].flags, 0x0001);
    EXPECT_TRUE(attrs[0].preFailure);
    EXPECT_EQ(attrs[0].rawValue, 0x0000ABCDEF123456ull);

    EXPECT_EQ(attrs[1].id, 0xC5);
    EXPECT_EQ(attrs[1].name, "Current_Pending_Sector");
    EXPECT_EQ(attrs[1].threshold, 50);
    EXPECT_FALSE(attrs[1].preFailure);
    EXPECT_EQ(attrs[1].rawValue, 2u);

    EXPECT_EQ(attrs[2].id, 0xC2);
    EXPECT_EQ(attrs[2].name, "Temperature_Celsius");
    EXPECT_EQ(attrs[2].threshold, 30);
}

TEST(AtaHealth, ParsesTruncatedTableWithoutInventingEntries) {
    uint8_t values[32]{};
    values[2] = 0x09;
    values[3] = 1; // flags bit 0, low byte
    values[5] = 90;
    values[6] = 80;
    values[7] = 42;

    const auto attrs = byteback::parseAtaSmartAttributes(values, sizeof(values));
    ASSERT_EQ(attrs.size(), 1u);
    EXPECT_EQ(attrs[0].id, 0x09);
    EXPECT_EQ(attrs[0].name, "Power_On_Hours");
    EXPECT_EQ(attrs[0].rawValue, 42u);
    EXPECT_EQ(attrs[0].threshold, 0);
}

TEST(AtaHealth, AppliesLegacySummaryFieldsFromAttributes) {
    uint8_t values[512]{};
    uint8_t thresholds[512]{};
    putAtaAttribute(values, 0, 0x05, 0x0001, 100, 100, 7);
    putAtaAttribute(values, 1, 0x09, 0x0000, 100, 100, 12345);
    putAtaAttribute(values, 2, 0xC2, 0x0000, 100, 100, 34);
    putAtaAttribute(values, 3, 0xC5, 0x0000, 100, 100, 3);

    const SmartStatus st = ataStatusFromTables(values, thresholds);
    EXPECT_EQ(st.reallocatedSectors, 7);
    EXPECT_EQ(st.powerOnHours, 12345);
    EXPECT_EQ(st.temperatureC, 34);
    EXPECT_EQ(st.pendingSectors, 3);
    EXPECT_EQ(st.healthVerdict, SmartHealthVerdict::Failing);
    EXPECT_STREQ(st.healthScore.c_str(), "Bad");
}

TEST(AtaHealth, PreFailureThresholdTripIsFailing) {
    uint8_t values[512]{};
    uint8_t thresholds[512]{};
    putAtaAttribute(values, 0, 0x05, 0x0001, 10, 10, 0);
    putAtaThreshold(thresholds, 0, 0x05, 10);

    const SmartStatus st = ataStatusFromTables(values, thresholds);
    EXPECT_EQ(st.healthVerdict, SmartHealthVerdict::Failing);
    EXPECT_STREQ(st.healthScore.c_str(), "Bad");
}

TEST(AtaHealth, AdvisoryThresholdTripIsWarning) {
    uint8_t values[512]{};
    uint8_t thresholds[512]{};
    putAtaAttribute(values, 0, 0xC5, 0x0000, 10, 10, 0);
    putAtaThreshold(thresholds, 0, 0xC5, 10);

    const SmartStatus st = ataStatusFromTables(values, thresholds);
    EXPECT_EQ(st.healthVerdict, SmartHealthVerdict::Warning);
    EXPECT_STREQ(st.healthScore.c_str(), "Warning");
}

TEST(AtaHealth, ValidNormalizedValuesAboveThresholdAreOk) {
    uint8_t values[512]{};
    uint8_t thresholds[512]{};
    putAtaAttribute(values, 0, 0x05, 0x0001, 11, 10, 0);
    putAtaAttribute(values, 1, 0xC5, 0x0000, 11, 10, 0);
    putAtaThreshold(thresholds, 0, 0x05, 10);
    putAtaThreshold(thresholds, 1, 0xC5, 10);

    const SmartStatus st = ataStatusFromTables(values, thresholds);
    EXPECT_EQ(st.healthVerdict, SmartHealthVerdict::Ok);
    EXPECT_STREQ(st.healthScore.c_str(), "Good");
}

TEST(AtaHealth, UnusedNormalizedValueDoesNotTripThreshold) {
    uint8_t values[512]{};
    uint8_t thresholds[512]{};
    putAtaAttribute(values, 0, 0x05, 0x0001, 0, 0, 0);
    putAtaThreshold(thresholds, 0, 0x05, 10);

    const SmartStatus st = ataStatusFromTables(values, thresholds);
    EXPECT_EQ(st.healthVerdict, SmartHealthVerdict::Ok);
}

TEST(AtaHealth, UnusedThresholdDoesNotTrip) {
    uint8_t values[512]{};
    uint8_t thresholds[512]{};
    putAtaAttribute(values, 0, 0x05, 0x0001, 10, 10, 0);
    putAtaThreshold(thresholds, 0, 0x05, 0xFF);

    const SmartStatus st = ataStatusFromTables(values, thresholds);
    EXPECT_EQ(st.healthVerdict, SmartHealthVerdict::Ok);
}

TEST(AtaHealth, NvmeCriticalWarningIsFailing) {
    SmartStatus st;
    st.isValid = true;
    st.isNvme = true;
    st.availableSpare = 100;
    st.availableSpareThreshold = 5;
    st.percentageUsed = 10;
    st.criticalWarning = 0x01;
    byteback::finalizeSmartHealth(st);
    EXPECT_EQ(st.healthVerdict, SmartHealthVerdict::Failing);
    EXPECT_STREQ(st.healthScore.c_str(), "Bad");
}

TEST(AtaHealth, NvmeSpareThresholdIsFailing) {
    SmartStatus st;
    st.isValid = true;
    st.isNvme = true;
    st.availableSpare = 5;
    st.availableSpareThreshold = 5;
    st.percentageUsed = 10;
    byteback::finalizeSmartHealth(st);
    EXPECT_EQ(st.healthVerdict, SmartHealthVerdict::Failing);
}

TEST(AtaHealth, NvmeEnduranceAndMediaErrorsAreWarnings) {
    SmartStatus worn;
    worn.isValid = true;
    worn.isNvme = true;
    worn.availableSpare = 100;
    worn.availableSpareThreshold = 5;
    worn.percentageUsed = 100;
    byteback::finalizeSmartHealth(worn);
    EXPECT_EQ(worn.healthVerdict, SmartHealthVerdict::Warning);

    SmartStatus errors = worn;
    errors.percentageUsed = 20;
    errors.mediaErrors = 1;
    byteback::finalizeSmartHealth(errors);
    EXPECT_EQ(errors.healthVerdict, SmartHealthVerdict::Warning);
}

TEST(AtaHealth, NvmeCleanHealthIsOkAndUnreadIsUnknown) {
    SmartStatus st;
    st.isValid = true;
    st.isNvme = true;
    st.availableSpare = 100;
    st.availableSpareThreshold = 5;
    st.percentageUsed = 20;
    byteback::finalizeSmartHealth(st);
    EXPECT_EQ(st.healthVerdict, SmartHealthVerdict::Ok);
    EXPECT_STREQ(st.healthScore.c_str(), "Good");

    SmartStatus unread;
    byteback::finalizeSmartHealth(unread);
    EXPECT_EQ(unread.healthVerdict, SmartHealthVerdict::Unknown);
    EXPECT_TRUE(unread.healthScore.empty());
}

TEST(AtaHealth, SmartNeedsTrimAckTreatsUnreadAsRisk) {
    SmartStatus unread;
    EXPECT_TRUE(smartNeedsTrimAck(unread));

    SmartStatus hdd;
    hdd.isValid = true;
    hdd.seekPenaltyKnown = true;
    hdd.isSsd = false;
    EXPECT_FALSE(smartNeedsTrimAck(hdd));

    SmartStatus ssd = hdd;
    ssd.isSsd = true;
    EXPECT_TRUE(smartNeedsTrimAck(ssd));

    SmartStatus noSeek = hdd;
    noSeek.seekPenaltyKnown = false;
    EXPECT_TRUE(smartNeedsTrimAck(noSeek));

    SmartStatus healthFail;
    healthFail.isValid = false;
    healthFail.seekPenaltyKnown = true;
    healthFail.isSsd = true;
    EXPECT_TRUE(smartNeedsTrimAck(healthFail));
}
