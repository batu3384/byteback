// Golden-fixture and hostile-input proofs for the hex structure templates.
#include "forensic/hex_templates.h"
#include "byteback_api.h"

#include <gtest/gtest.h>

#include <cstring>
#include <vector>

using byteback::HexTemplateResult;
using byteback::decodeHexTemplate;
using byteback::detectHexTemplate;
using byteback::hexTemplateToJson;

namespace {

std::vector<uint8_t> buffer(size_t size)
{
    return std::vector<uint8_t>(size, 0);
}

void put(std::vector<uint8_t>& buf, size_t off, const char* bytes, size_t len)
{
    std::memcpy(buf.data() + off, bytes, len);
}

void putU16(std::vector<uint8_t>& buf, size_t off, uint16_t v)
{
    buf[off] = static_cast<uint8_t>(v & 0xFF);
    buf[off + 1] = static_cast<uint8_t>(v >> 8);
}

void putU32(std::vector<uint8_t>& buf, size_t off, uint32_t v)
{
    for (int i = 0; i < 4; ++i) buf[off + i] = static_cast<uint8_t>(v >> (i * 8));
}

void putU64(std::vector<uint8_t>& buf, size_t off, uint64_t v)
{
    for (int i = 0; i < 8; ++i) buf[off + i] = static_cast<uint8_t>(v >> (i * 8));
}

const byteback::HexTemplateField* findField(const HexTemplateResult& r, const char* name)
{
    for (const auto& f : r.fields) {
        if (f.name == name) return &f;
    }
    return nullptr;
}

std::vector<uint8_t> ntfsBootSector()
{
    auto buf = buffer(512);
    buf[0] = 0xEB; buf[1] = 0x52; buf[2] = 0x90;
    put(buf, 3, "NTFS    ", 8);
    putU16(buf, 11, 512);
    buf[13] = 8;
    putU64(buf, 40, 1024000);
    putU64(buf, 48, 4);
    buf[64] = 0xF6; // -10: clusters per record means 1024-byte records
    buf[510] = 0x55; buf[511] = 0xAA;
    return buf;
}

} // namespace

TEST(HexTemplates, NtfsBootDecodesFields)
{
    const auto sector = ntfsBootSector();
    const HexTemplateResult r = decodeHexTemplate(sector.data(), sector.size(), "ntfs_boot");
    ASSERT_TRUE(r.matched);
    EXPECT_EQ(r.templateName, "ntfs_boot");

    const auto* oem = findField(r, "OEM ID");
    ASSERT_NE(oem, nullptr);
    EXPECT_EQ(oem->decoded, "NTFS");
    EXPECT_EQ(oem->offset, 3u);

    const auto* bps = findField(r, "Bytes per sector");
    ASSERT_NE(bps, nullptr);
    EXPECT_EQ(bps->decoded, "512");

    const auto* rec = findField(r, "Clusters per MFT record");
    ASSERT_NE(rec, nullptr);
    EXPECT_EQ(rec->decoded, "-10");
}

TEST(HexTemplates, DetectsNtfsBoot)
{
    const auto sector = ntfsBootSector();
    EXPECT_EQ(detectHexTemplate(sector.data(), sector.size()).templateName, "ntfs_boot");
}

TEST(HexTemplates, DetectsLuks)
{
    auto buf = buffer(1024);
    put(buf, 0, "LUKS\xba\xbe", 6);
    buf[6] = 0; buf[7] = 1;
    put(buf, 8, "aes", 3);
    EXPECT_EQ(detectHexTemplate(buf.data(), buf.size()).templateName, "luks");
}

TEST(HexTemplates, DetectsGpt)
{
    auto buf = buffer(512);
    put(buf, 0, "EFI PART", 8);
    const HexTemplateResult r = detectHexTemplate(buf.data(), buf.size());
    EXPECT_EQ(r.templateName, "gpt");
    EXPECT_NE(findField(r, "Backup LBA"), nullptr);
}

TEST(HexTemplates, DetectsMbrBySignatureOnly)
{
    auto buf = buffer(512);
    buf[510] = 0x55; buf[511] = 0xAA;
    buf[450] = 0x07; // NTFS partition type
    const HexTemplateResult r = detectHexTemplate(buf.data(), buf.size());
    EXPECT_EQ(r.templateName, "mbr");
    const auto* type = findField(r, "Partition 1 type");
    ASSERT_NE(type, nullptr);
    EXPECT_EQ(type->decoded, "07");
}

TEST(HexTemplates, DetectsMftRecord)
{
    auto buf = buffer(1024);
    put(buf, 0, "FILE", 4);
    EXPECT_EQ(detectHexTemplate(buf.data(), buf.size()).templateName, "mft_record");
}

TEST(HexTemplates, DetectsExt4ByMagic)
{
    auto buf = buffer(1024);
    putU16(buf, 56, 0xEF53);
    putU32(buf, 0, 65536);
    const HexTemplateResult r = detectHexTemplate(buf.data(), buf.size());
    EXPECT_EQ(r.templateName, "ext4_superblock");
    const auto* inodes = findField(r, "Inode count");
    ASSERT_NE(inodes, nullptr);
    EXPECT_EQ(inodes->decoded, "65536");
}

TEST(HexTemplates, DetectsPeAcrossOffset)
{
    auto buf = buffer(1024);
    put(buf, 0, "MZ", 2);
    putU32(buf, 0x3C, 0x80);
    put(buf, 0x80, "PE\0\0", 4);
    putU16(buf, 0x84, 0x8664); // x64 machine
    const HexTemplateResult r = detectHexTemplate(buf.data(), buf.size());
    EXPECT_EQ(r.templateName, "pe");
    const auto* machine = findField(r, "Machine");
    ASSERT_NE(machine, nullptr);
    EXPECT_EQ(machine->decoded, "34404");
    EXPECT_EQ(machine->offset, 0x84u);
}

TEST(HexTemplates, TruncatedInputDecodesPrefixOnly)
{
    auto sector = ntfsBootSector();
    sector.resize(16); // cut off everything past the BPB start
    const HexTemplateResult r = decodeHexTemplate(sector.data(), sector.size(), "ntfs_boot");
    ASSERT_TRUE(r.matched);
    EXPECT_NE(findField(r, "OEM ID"), nullptr);
    EXPECT_EQ(findField(r, "Total sectors"), nullptr); // beyond the cut
}

TEST(HexTemplates, GarbageMatchesNothing)
{
    auto buf = buffer(512);
    for (size_t i = 0; i < buf.size(); ++i) buf[i] = static_cast<uint8_t>(i * 31 + 7);
    EXPECT_FALSE(detectHexTemplate(buf.data(), buf.size()).matched);
}

TEST(HexTemplates, UnknownTemplateUnmatched)
{
    auto buf = buffer(512);
    EXPECT_FALSE(decodeHexTemplate(buf.data(), buf.size(), "not_a_template").matched);
}

TEST(HexTemplates, JsonRoundTripsShape)
{
    const auto sector = ntfsBootSector();
    const HexTemplateResult r = decodeHexTemplate(sector.data(), sector.size(), "ntfs_boot");
    const std::string json = hexTemplateToJson(r);
    EXPECT_NE(json.find("\"template\":\"ntfs_boot\""), std::string::npos);
    EXPECT_NE(json.find("\"name\":\"OEM ID\""), std::string::npos);
    EXPECT_NE(json.find("\"offset\":3"), std::string::npos);
    EXPECT_NE(json.find("\"value\":\"NTFS\""), std::string::npos);
}

TEST(HexTemplates, EmptyInputSafe)
{
    const uint8_t dummy = 0;
    EXPECT_FALSE(detectHexTemplate(&dummy, 0).matched);
    EXPECT_FALSE(detectHexTemplate(nullptr, 0).matched);
    const HexTemplateResult r = decodeHexTemplate(&dummy, 1, "ntfs_boot");
    EXPECT_TRUE(r.matched);   // named decode never crashes...
    EXPECT_TRUE(r.fields.empty()); // ...but yields nothing past the byte
}

TEST(HexTemplatesFacade, DecodesThroughCAbi)
{
    const auto sector = ntfsBootSector();
    char json[4096];
    const int n = bb_hex_decode_template(sector.data(), static_cast<uint32_t>(sector.size()),
                                         nullptr, json, sizeof json);
    ASSERT_GT(n, 0);
    EXPECT_NE(std::string(json).find("\"template\":\"ntfs_boot\""), std::string::npos);
}

TEST(HexTemplatesFacade, SmallBufferDistinctError)
{
    const auto sector = ntfsBootSector();
    char json[16];
    EXPECT_EQ(bb_hex_decode_template(sector.data(), static_cast<uint32_t>(sector.size()),
                                     "ntfs_boot", json, sizeof json), -2);
}

TEST(HexTemplatesFacade, GarbageNegativeMatch)
{
    std::vector<uint8_t> buf(512, 0x41);
    char json[4096];
    EXPECT_EQ(bb_hex_decode_template(buf.data(), static_cast<uint32_t>(buf.size()),
                                     nullptr, json, sizeof json), -1);
}


TEST(HexTemplatesPhase6, DetectsSixEnterpriseStructureTemplates) {
    // 1) ReFS Boot Sector
    std::vector<uint8_t> refs(512, 0);
    std::memcpy(refs.data() + 3, "ReFS\0\0\0\0", 8);
    std::memcpy(refs.data() + 0x10, "FSRS", 4);
    refs[0x28] = 3; refs[0x29] = 4;
    auto r1 = byteback::detectHexTemplate(refs.data(), static_cast<uint32_t>(refs.size()));
    EXPECT_TRUE(r1.matched);
    EXPECT_EQ(r1.templateName, "refs_boot");

    // 2) ZFS Uberblock
    std::vector<uint8_t> zfs(128, 0);
    zfs[0] = 0x0C; zfs[1] = 0xB1; zfs[2] = 0xBA; zfs[3] = 0x00;
    auto r2 = byteback::detectHexTemplate(zfs.data(), static_cast<uint32_t>(zfs.size()));
    EXPECT_TRUE(r2.matched);
    EXPECT_EQ(r2.templateName, "zfs_uberblock");

    // 3) VMFS VOLINFO
    std::vector<uint8_t> vmfs(1024, 0);
    vmfs[0] = 0x0D; vmfs[1] = 0xD0; vmfs[2] = 0x01; vmfs[3] = 0xC0;
    vmfs[4] = 6;
    auto r3 = byteback::detectHexTemplate(vmfs.data(), static_cast<uint32_t>(vmfs.size()));
    EXPECT_TRUE(r3.matched);
    EXPECT_EQ(r3.templateName, "vmfs_volinfo");

    // 4) HFS+ Volume Header
    std::vector<uint8_t> hfs(128, 0);
    hfs[0] = 'H'; hfs[1] = '+';
    auto r4 = byteback::detectHexTemplate(hfs.data(), static_cast<uint32_t>(hfs.size()));
    EXPECT_TRUE(r4.matched);
    EXPECT_EQ(r4.templateName, "hfsplus_header");

    // 5) Storage Spaces SDBC
    std::vector<uint8_t> sdb(64, 0);
    std::memcpy(sdb.data(), "SDBC", 4);
    auto r5 = byteback::detectHexTemplate(sdb.data(), static_cast<uint32_t>(sdb.size()));
    EXPECT_TRUE(r5.matched);
    EXPECT_EQ(r5.templateName, "storage_spaces_sdb");

    // 6) LDM PRIVHEAD
    std::vector<uint8_t> ldm(512, 0);
    std::memcpy(ldm.data(), "PRIVHEAD", 8);
    auto r6 = byteback::detectHexTemplate(ldm.data(), static_cast<uint32_t>(ldm.size()));
    EXPECT_TRUE(r6.matched);
    EXPECT_EQ(r6.templateName, "ldm_privhead");
}
