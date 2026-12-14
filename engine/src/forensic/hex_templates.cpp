// Structure templates for the expert hex view. Pure byte decoding — no disk
// access, no allocation beyond the result vector. Every template bounds-checks
// its fields against the input length, so truncated or hostile input decodes
// to fewer fields, never to a crash.
#include "forensic/hex_templates.h"

#include <cstdio>
#include <cstring>

namespace byteback {

namespace {

uint16_t le16(const uint8_t* p) { return static_cast<uint16_t>(p[0] | (p[1] << 8)); }
uint32_t le32(const uint8_t* p)
{
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
uint64_t le64(const uint8_t* p)
{
    return static_cast<uint64_t>(le32(p)) | (static_cast<uint64_t>(le32(p + 4)) << 32);
}
uint16_t be16(const uint8_t* p) { return static_cast<uint16_t>((p[0] << 8) | p[1]); }
uint32_t be32(const uint8_t* p)
{
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}
uint64_t be64(const uint8_t* p)
{
    return (static_cast<uint64_t>(be32(p)) << 32) | be32(p + 4);
}

std::string hexOf(const uint8_t* data, uint32_t len)
{
    static const char digits[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (uint32_t i = 0; i < len; ++i) {
        out += digits[data[i] >> 4];
        out += digits[data[i] & 0xF];
    }
    return out;
}

std::string asciiOf(const uint8_t* data, uint32_t len)
{
    std::string out;
    for (uint32_t i = 0; i < len; ++i) {
        if (data[i] == 0) break;
        out += (data[i] >= 32 && data[i] < 127) ? static_cast<char>(data[i]) : '.';
    }
    // Trim trailing spaces for the fixed-padded OEM fields.
    while (!out.empty() && out.back() == ' ') out.pop_back();
    return out;
}

enum class FieldType { U8, U16LE, U32LE, U64LE, I8, U16BE, U32BE, U64BE, Ascii, Hex, Guid };

struct FieldDef {
    const char* name;
    uint32_t offset;
    uint32_t length; // byte length in the structure (int types ignore over-length)
    FieldType type;
};

// Reads field bytes when fully inside the input, formats hex + decoded value.
bool decodeField(const uint8_t* data, uint32_t len, const FieldDef& def, HexTemplateField& out)
{
    if (def.offset >= len || len - def.offset < def.length) return false;
    const uint8_t* p = data + def.offset;
    out.name = def.name;
    out.offset = def.offset;
    out.length = def.length;
    out.rawHex = hexOf(p, def.length > 32 ? 32 : def.length);

    char num[48];
    switch (def.type) {
    case FieldType::U8:
        std::snprintf(num, sizeof num, "%u", p[0]);
        out.decoded = num;
        break;
    case FieldType::I8:
        std::snprintf(num, sizeof num, "%d", static_cast<int8_t>(p[0]));
        out.decoded = num;
        break;
    case FieldType::U16LE:
        std::snprintf(num, sizeof num, "%u", le16(p));
        out.decoded = num;
        break;
    case FieldType::U32LE:
        std::snprintf(num, sizeof num, "%u", le32(p));
        out.decoded = num;
        break;
    case FieldType::U64LE:
        std::snprintf(num, sizeof num, "%llu", static_cast<unsigned long long>(le64(p)));
        out.decoded = num;
        break;
    case FieldType::U16BE:
        std::snprintf(num, sizeof num, "%u", be16(p));
        out.decoded = num;
        break;
    case FieldType::U32BE:
        std::snprintf(num, sizeof num, "%u", be32(p));
        out.decoded = num;
        break;
    case FieldType::U64BE:
        std::snprintf(num, sizeof num, "%llu", static_cast<unsigned long long>(be64(p)));
        out.decoded = num;
        break;
    case FieldType::Ascii:
        out.decoded = asciiOf(p, def.length);
        break;
    case FieldType::Hex:
        out.decoded = hexOf(p, def.length);
        break;
    case FieldType::Guid: {
        if (def.length < 16) return false;
        std::snprintf(num, sizeof num,
                      "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                      le32(p), le16(p + 4), le16(p + 6), p[8], p[9],
                      p[10], p[11], p[12], p[13], p[14], p[15]);
        out.decoded = num;
        break;
    }
    }
    return true;
}

HexTemplateResult decodeFields(const char* name, const uint8_t* data, uint32_t len,
                               const FieldDef* defs, size_t count)
{
    HexTemplateResult result;
    result.matched = true;
    result.templateName = name;
    for (size_t i = 0; i < count; ++i) {
        HexTemplateField field;
        if (decodeField(data, len, defs[i], field)) {
            result.fields.push_back(std::move(field));
        }
    }
    return result;
}

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

const FieldDef kNtfsBoot[] = {
    {"Jump instruction", 0, 3, FieldType::Hex},
    {"OEM ID", 3, 8, FieldType::Ascii},
    {"Bytes per sector", 11, 2, FieldType::U16LE},
    {"Sectors per cluster", 13, 1, FieldType::U8},
    {"Media descriptor", 21, 1, FieldType::Hex},
    {"Total sectors", 40, 8, FieldType::U64LE},
    {"MFT cluster", 48, 8, FieldType::U64LE},
    {"MFT mirror cluster", 56, 8, FieldType::U64LE},
    {"Clusters per MFT record", 64, 1, FieldType::I8},
    {"Clusters per index record", 68, 1, FieldType::I8},
    {"Volume serial", 72, 8, FieldType::Hex},
    {"Boot signature", 510, 2, FieldType::Hex},
};

const FieldDef kMftRecord[] = {
    {"Signature", 0, 4, FieldType::Ascii},
    {"Fixup array offset", 4, 2, FieldType::U16LE},
    {"Fixup entries", 6, 2, FieldType::U16LE},
    {"Log file sequence", 8, 8, FieldType::U64LE},
    {"Sequence number", 16, 2, FieldType::U16LE},
    {"Hard link count", 18, 2, FieldType::U16LE},
    {"Attributes offset", 20, 2, FieldType::U16LE},
    {"Flags", 22, 2, FieldType::Hex},
    {"Used size", 24, 4, FieldType::U32LE},
    {"Allocated size", 28, 4, FieldType::U32LE},
    {"Base record reference", 32, 8, FieldType::U64LE},
    {"Next attribute id", 40, 2, FieldType::U16LE},
};

const FieldDef kFat32Bpb[] = {
    {"Jump instruction", 0, 3, FieldType::Hex},
    {"OEM ID", 3, 8, FieldType::Ascii},
    {"Bytes per sector", 11, 2, FieldType::U16LE},
    {"Sectors per cluster", 13, 1, FieldType::U8},
    {"Reserved sectors", 14, 2, FieldType::U16LE},
    {"FAT count", 16, 1, FieldType::U8},
    {"Media descriptor", 21, 1, FieldType::Hex},
    {"Hidden sectors", 28, 4, FieldType::U32LE},
    {"Total sectors", 32, 4, FieldType::U32LE},
    {"Sectors per FAT", 36, 4, FieldType::U32LE},
    {"Root cluster", 44, 4, FieldType::U32LE},
    {"FS info sector", 48, 2, FieldType::U16LE},
    {"Volume serial", 67, 4, FieldType::Hex},
    {"Boot signature", 510, 2, FieldType::Hex},
};

const FieldDef kExfatBoot[] = {
    {"Jump instruction", 0, 3, FieldType::Hex},
    {"File system name", 3, 8, FieldType::Ascii},
    {"Partition offset", 64, 8, FieldType::U64LE},
    {"Volume length", 72, 8, FieldType::U64LE},
    {"FAT offset", 80, 4, FieldType::U32LE},
    {"FAT length", 84, 4, FieldType::U32LE},
    {"Cluster heap offset", 88, 4, FieldType::U32LE},
    {"Cluster count", 92, 4, FieldType::U32LE},
    {"Root cluster", 96, 4, FieldType::U32LE},
    {"Volume serial", 100, 4, FieldType::Hex},
    {"Bytes per sector shift", 108, 1, FieldType::U8},
    {"Sectors per cluster shift", 109, 1, FieldType::U8},
};

const FieldDef kExt4Superblock[] = {
    {"Inode count", 0, 4, FieldType::U32LE},
    {"Block count", 4, 4, FieldType::U32LE},
    {"Reserved blocks", 8, 4, FieldType::U32LE},
    {"Free blocks", 12, 4, FieldType::U32LE},
    {"Free inodes", 16, 4, FieldType::U32LE},
    {"First data block", 20, 4, FieldType::U32LE},
    {"Block size shift", 24, 4, FieldType::U32LE},
    {"Blocks per group", 32, 4, FieldType::U32LE},
    {"Inodes per group", 40, 4, FieldType::U32LE},
    {"Magic", 56, 2, FieldType::Hex},
    {"State", 58, 2, FieldType::Hex},
    {"Revision level", 76, 4, FieldType::U32LE},
    {"Inode size", 88, 2, FieldType::U16LE},
    {"UUID", 104, 16, FieldType::Hex},
    {"Volume name", 120, 16, FieldType::Ascii},
};

const FieldDef kXfsSuperblock[] = {
    {"Magic", 0, 4, FieldType::Ascii},
    {"Block size", 4, 4, FieldType::U32BE},
    {"Total blocks", 8, 8, FieldType::U64BE},
    {"UUID", 32, 16, FieldType::Hex},
    {"Root inode", 56, 8, FieldType::U64BE},
    {"Allocation group count", 88, 4, FieldType::U32BE},
    {"Blocks per allocation group", 92, 4, FieldType::U32BE},
    {"Inodes per block", 104, 1, FieldType::U8},
    {"Filesystem version", 108, 2, FieldType::U16BE},
    {"Sector size", 112, 2, FieldType::U16BE},
    {"Inode size", 114, 2, FieldType::U16BE},
};

const FieldDef kBtrfsSuperblock[] = {
    {"Checksum", 0, 32, FieldType::Hex},
    {"FSID", 32, 16, FieldType::Hex},
    {"Superblock address", 48, 8, FieldType::U64LE},
    {"Magic", 64, 8, FieldType::Ascii},
    {"Generation", 72, 8, FieldType::U64LE},
    {"Root tree root", 80, 8, FieldType::U64LE},
    {"Chunk tree root", 88, 8, FieldType::U64LE},
    {"Total bytes", 112, 8, FieldType::U64LE},
    {"Bytes used", 120, 8, FieldType::U64LE},
    {"Sector size", 128, 4, FieldType::U32LE},
    {"Node size", 132, 4, FieldType::U32LE},
};

const FieldDef kApfsNxsb[] = {
    {"Checksum", 0, 8, FieldType::Hex},
    {"Object id", 8, 8, FieldType::U64LE},
    {"Transaction id", 16, 8, FieldType::U64LE},
    {"Object type", 24, 4, FieldType::Hex},
    {"Magic", 32, 4, FieldType::Ascii},
    {"Block size", 36, 4, FieldType::U32LE},
    {"Block count", 40, 8, FieldType::U64LE},
    {"Container features", 48, 8, FieldType::Hex},
    {"Next object id", 104, 8, FieldType::U64LE},
    {"Next transaction id", 112, 8, FieldType::U64LE},
};

const FieldDef kBitlockerFve[] = {
    {"Jump instruction", 0, 3, FieldType::Hex},
    {"Signature", 3, 8, FieldType::Ascii},
    {"Bytes per sector", 11, 2, FieldType::U16LE},
    {"Sectors per cluster", 13, 1, FieldType::U8},
    {"Metadata LCN block 1", 104, 8, FieldType::U64LE},
    {"Metadata LCN block 2", 112, 8, FieldType::U64LE},
    {"Metadata LCN block 3", 120, 8, FieldType::U64LE},
};

const FieldDef kLuks[] = {
    {"Magic", 0, 6, FieldType::Hex},
    {"Version", 6, 2, FieldType::U16BE},
    {"Cipher name", 8, 32, FieldType::Ascii},
    {"Cipher mode", 40, 32, FieldType::Ascii},
    {"Hash spec", 72, 32, FieldType::Ascii},
    {"Payload offset", 104, 4, FieldType::U32BE},
    {"Key bytes", 108, 4, FieldType::U32BE},
    {"Master key digest", 112, 20, FieldType::Hex},
    {"UUID", 168, 40, FieldType::Ascii},
};

const FieldDef kUfsSuperblock[] = {
    {"Superblock offset (fs_sblkno)", 8, 4, FieldType::U32LE},
    {"Cylinder group offset (fs_cblkno)", 12, 4, FieldType::U32LE},
    {"Inode table offset (fs_iblkno)", 16, 4, FieldType::U32LE},
    {"Cylinder group count (fs_ncg)", 44, 4, FieldType::U32LE},
    {"Block size (fs_bsize)", 48, 4, FieldType::U32LE},
    {"Fragment size (fs_fsize)", 52, 4, FieldType::U32LE},
    {"Fragments per block (fs_frag)", 56, 4, FieldType::U32LE},
    {"Inodes per CG (fs_ipg)", 184, 4, FieldType::U32LE},
    {"Fragments per CG (fs_fpg)", 188, 4, FieldType::U32LE},
    {"Volume name (fs_volname)", 680, 32, FieldType::Ascii},
    {"UFS2 total fragments (fs_size)", 1088, 8, FieldType::U64LE},
    {"Magic (fs_magic)", 1372, 4, FieldType::Hex},
};

const FieldDef kF2fsSuperblock[] = {
    {"Magic (0xF2F52010)", 0, 4, FieldType::Hex},
    {"Major version", 4, 2, FieldType::U16LE},
    {"Minor version", 6, 2, FieldType::U16LE},
    {"Log sector size", 8, 4, FieldType::U32LE},
    {"Log block size", 16, 4, FieldType::U32LE},
    {"Segment count", 36, 4, FieldType::U32LE},
    {"NAT segment count", 48, 4, FieldType::U32LE},
    {"Checkpoint block addr", 72, 4, FieldType::U32LE},
    {"NAT block addr", 80, 4, FieldType::U32LE},
    {"Main area block addr", 88, 4, FieldType::U32LE},
    {"Root inode (root_ino)", 92, 4, FieldType::U32LE},
};

const FieldDef kGpt[] = {
    {"Signature", 0, 8, FieldType::Ascii},
    {"Revision", 8, 4, FieldType::Hex},
    {"Header size", 12, 4, FieldType::U32LE},
    {"Header CRC32", 16, 4, FieldType::Hex},
    {"Current LBA", 24, 8, FieldType::U64LE},
    {"Backup LBA", 32, 8, FieldType::U64LE},
    {"First usable LBA", 40, 8, FieldType::U64LE},
    {"Last usable LBA", 48, 8, FieldType::U64LE},
    {"Disk GUID", 56, 16, FieldType::Guid},
    {"Entries LBA", 72, 8, FieldType::U64LE},
    {"Entry count", 80, 4, FieldType::U32LE},
    {"Entry size", 84, 4, FieldType::U32LE},
};

const FieldDef kMbr[] = {
    {"Partition 1 status", 446, 1, FieldType::Hex},
    {"Partition 1 type", 450, 1, FieldType::Hex},
    {"Partition 1 LBA start", 454, 4, FieldType::U32LE},
    {"Partition 1 sectors", 458, 4, FieldType::U32LE},
    {"Partition 2 status", 462, 1, FieldType::Hex},
    {"Partition 2 type", 466, 1, FieldType::Hex},
    {"Partition 2 LBA start", 470, 4, FieldType::U32LE},
    {"Partition 2 sectors", 474, 4, FieldType::U32LE},
    {"Partition 3 type", 482, 1, FieldType::Hex},
    {"Partition 4 type", 498, 1, FieldType::Hex},
    {"Boot signature", 510, 2, FieldType::Hex},
};

const FieldDef kElf[] = {
    {"Magic", 0, 4, FieldType::Hex},
    {"Class", 4, 1, FieldType::U8},
    {"Endianness", 5, 1, FieldType::U8},
    {"Type", 16, 2, FieldType::U16LE},
    {"Machine", 18, 2, FieldType::U16LE},
    {"Entry point", 24, 8, FieldType::U64LE},
};

bool bytesAt(const uint8_t* data, uint32_t len, uint32_t off, const char* sig, uint32_t sigLen)
{
    return off + sigLen <= len && std::memcmp(data + off, sig, sigLen) == 0;
}

} // namespace

static const FieldDef kRefsBoot[] = {
    {"Jump instruction", 0x00, 3, FieldType::Hex},
    {"OEM ID (ReFS)", 0x03, 8, FieldType::Ascii},
    {"FS identifier (FSRS)", 0x10, 4, FieldType::Ascii},
    {"Boot sector length", 0x14, 2, FieldType::U16LE},
    {"Volume sectors", 0x18, 8, FieldType::U64LE},
    {"Bytes per sector", 0x20, 4, FieldType::U32LE},
    {"Sectors per cluster", 0x24, 4, FieldType::U32LE},
    {"Major version", 0x28, 1, FieldType::U8},
    {"Minor version", 0x29, 1, FieldType::U8},
    {"Volume serial", 0x38, 8, FieldType::Hex},
};

static const FieldDef kZfsUberblock[] = {
    {"Uberblock magic", 0x00, 8, FieldType::Hex},
    {"SPA version", 0x08, 8, FieldType::U64LE},
    {"Transaction group (TXG)", 0x10, 8, FieldType::U64LE},
    {"GUID sum", 0x18, 8, FieldType::Hex},
    {"Timestamp (Unix)", 0x20, 8, FieldType::U64LE},
    {"Root blkptr DVA0", 0x28, 16, FieldType::Hex},
};

static const FieldDef kVmfsVolinfo[] = {
    {"VOLINFO magic", 0x00, 4, FieldType::Hex},
    {"VMFS version", 0x04, 4, FieldType::U32LE},
    {"Volume name", 0x12, 28, FieldType::Ascii},
    {"LVM size bytes", 0x200, 8, FieldType::U64LE},
    {"First segment", 0x278, 4, FieldType::U32LE},
    {"Last segment", 0x280, 4, FieldType::U32LE},
    {"Extent count", 0x290, 4, FieldType::U32LE},
};

static const FieldDef kHfsPlusHeader[] = {
    {"Signature (H+/HX)", 0x00, 2, FieldType::Ascii},
    {"Version", 0x02, 2, FieldType::U16BE},
    {"Attributes", 0x04, 4, FieldType::Hex},
    {"Last mounted version", 0x08, 4, FieldType::Ascii},
    {"File count", 0x20, 4, FieldType::U32BE},
    {"Folder count", 0x24, 4, FieldType::U32BE},
    {"Block size", 0x28, 4, FieldType::U32BE},
    {"Total blocks", 0x2C, 4, FieldType::U32BE},
    {"Free blocks", 0x30, 4, FieldType::U32BE},
};

static const FieldDef kStorageSpacesSdb[] = {
    {"Signature (SDBC/SDBB)", 0x00, 4, FieldType::Ascii},
    {"Record size", 0x04, 4, FieldType::U32BE},
    {"Pool GUID", 0x10, 16, FieldType::Hex},
    {"Drive GUID", 0x20, 16, FieldType::Hex},
};

static const FieldDef kLdmPrivhead[] = {
    {"Signature (PRIVHEAD)", 0x00, 8, FieldType::Ascii},
    {"Checksum", 0x08, 4, FieldType::Hex},
    {"Major version", 0x0C, 2, FieldType::U16BE},
    {"Minor version", 0x0E, 2, FieldType::U16BE},
    {"Disk ID GUID", 0x30, 36, FieldType::Ascii},
    {"Disk group GUID", 0xB8, 36, FieldType::Ascii},
};

HexTemplateResult decodeHexTemplate(const uint8_t* data, uint32_t len, const char* templateName)
{
    if (data == nullptr || templateName == nullptr) return {};
    const std::string name = templateName;

    if (name == "ntfs_boot") return decodeFields(name.c_str(), data, len, kNtfsBoot, ARRAY_LEN(kNtfsBoot));
    if (name == "mft_record") return decodeFields(name.c_str(), data, len, kMftRecord, ARRAY_LEN(kMftRecord));
    if (name == "fat32_bpb") return decodeFields(name.c_str(), data, len, kFat32Bpb, ARRAY_LEN(kFat32Bpb));
    if (name == "exfat_boot") return decodeFields(name.c_str(), data, len, kExfatBoot, ARRAY_LEN(kExfatBoot));
    if (name == "ext4_superblock") return decodeFields(name.c_str(), data, len, kExt4Superblock, ARRAY_LEN(kExt4Superblock));
    if (name == "xfs_superblock") return decodeFields(name.c_str(), data, len, kXfsSuperblock, ARRAY_LEN(kXfsSuperblock));
    if (name == "btrfs_superblock") return decodeFields(name.c_str(), data, len, kBtrfsSuperblock, ARRAY_LEN(kBtrfsSuperblock));
    if (name == "apfs_nxsb") return decodeFields(name.c_str(), data, len, kApfsNxsb, ARRAY_LEN(kApfsNxsb));
    if (name == "bitlocker_fve") return decodeFields(name.c_str(), data, len, kBitlockerFve, ARRAY_LEN(kBitlockerFve));
    if (name == "luks") return decodeFields(name.c_str(), data, len, kLuks, ARRAY_LEN(kLuks));
    if (name == "ufs_superblock") return decodeFields(name.c_str(), data, len, kUfsSuperblock, ARRAY_LEN(kUfsSuperblock));
    if (name == "f2fs_superblock") return decodeFields(name.c_str(), data, len, kF2fsSuperblock, ARRAY_LEN(kF2fsSuperblock));
    if (name == "gpt") return decodeFields(name.c_str(), data, len, kGpt, ARRAY_LEN(kGpt));
    if (name == "mbr") return decodeFields(name.c_str(), data, len, kMbr, ARRAY_LEN(kMbr));
    if (name == "refs_boot") return decodeFields(name.c_str(), data, len, kRefsBoot, ARRAY_LEN(kRefsBoot));
    if (name == "zfs_uberblock") return decodeFields(name.c_str(), data, len, kZfsUberblock, ARRAY_LEN(kZfsUberblock));
    if (name == "vmfs_volinfo") return decodeFields(name.c_str(), data, len, kVmfsVolinfo, ARRAY_LEN(kVmfsVolinfo));
    if (name == "hfsplus_header") return decodeFields(name.c_str(), data, len, kHfsPlusHeader, ARRAY_LEN(kHfsPlusHeader));
    if (name == "storage_spaces_sdb") return decodeFields(name.c_str(), data, len, kStorageSpacesSdb, ARRAY_LEN(kStorageSpacesSdb));
    if (name == "ldm_privhead") return decodeFields(name.c_str(), data, len, kLdmPrivhead, ARRAY_LEN(kLdmPrivhead));
    if (name == "elf") return decodeFields(name.c_str(), data, len, kElf, ARRAY_LEN(kElf));
    if (name == "pe") {
        // The PE header lives at the offset stored at 0x3C; decode it as a
        // shifted view so field offsets read naturally for the user.
        static const FieldDef kDos[] = {
            {"MZ signature", 0, 2, FieldType::Ascii},
            {"PE header offset", 0x3C, 4, FieldType::U32LE},
        };
        HexTemplateResult result = decodeFields(name.c_str(), data, len, kDos, ARRAY_LEN(kDos));
        if (len >= 0x40) {
            const uint32_t peOff = le32(data + 0x3C);
            if (peOff + 24 <= len && bytesAt(data, len, peOff, "PE\0\0", 4)) {
                const uint8_t* pe = data + peOff;
                const uint32_t base = peOff;
                auto add = [&](const char* fname, uint32_t rel, uint32_t flen, FieldType type) {
                    HexTemplateField field;
                    FieldDef def{fname, base + rel, flen, type};
                    if (decodeField(data, len, def, field)) result.fields.push_back(std::move(field));
                };
                add("PE signature", 0, 4, FieldType::Hex);
                add("Machine", 4, 2, FieldType::U16LE);
                add("Section count", 6, 2, FieldType::U16LE);
                add("Timestamp", 8, 4, FieldType::U32LE);
                add("Characteristics", 22, 2, FieldType::Hex);
                add("Optional header magic", 24, 2, FieldType::Hex);
                add("Entry point RVA", 40, 4, FieldType::U32LE);
            }
        }
        return result;
    }
    return {};
}

HexTemplateResult detectHexTemplate(const uint8_t* data, uint32_t len)
{
    if (data == nullptr || len < 4) return {};

    // Distinctive magics first, then positional filesystem signatures, with
    // the weakest discriminator (MBR boot signature) last.
    if (len >= 8 && bytesAt(data, len, 0, "LUKS\xba\xbe", 6))
        return decodeHexTemplate(data, len, "luks");
    if (bytesAt(data, len, 0, "XFSB", 4))
        return decodeHexTemplate(data, len, "xfs_superblock");
    if (bytesAt(data, len, 0, "\x7f" "ELF", 4))
        return decodeHexTemplate(data, len, "elf");
    if (bytesAt(data, len, 64, "_BHRfS_M", 8))
        return decodeHexTemplate(data, len, "btrfs_superblock");
    if (bytesAt(data, len, 32, "NXSB", 4))
        return decodeHexTemplate(data, len, "apfs_nxsb");
    if (bytesAt(data, len, 0, "FILE", 4) || bytesAt(data, len, 0, "BAAD", 4))
        return decodeHexTemplate(data, len, "mft_record");
    if (bytesAt(data, len, 3, "NTFS    ", 8))
        return decodeHexTemplate(data, len, "ntfs_boot");
    if (bytesAt(data, len, 3, "ReFS\0\0\0\0", 8) || bytesAt(data, len, 3, "ReFS", 4))
        return decodeHexTemplate(data, len, "refs_boot");
    if (bytesAt(data, len, 0, "PRIVHEAD", 8))
        return decodeHexTemplate(data, len, "ldm_privhead");
    if (bytesAt(data, len, 0, "SDBC", 4) || bytesAt(data, len, 0, "SDBB", 4))
        return decodeHexTemplate(data, len, "storage_spaces_sdb");
    if (len >= 8 && (le32(data) == 0x00BAB10Cu || (data[0] == 0x00 && data[1] == 0xBA && data[2] == 0xB1 && data[3] == 0x0C)))
        return decodeHexTemplate(data, len, "zfs_uberblock");
    if (len >= 8 && le32(data) == 0xC001D00Du)
        return decodeHexTemplate(data, len, "vmfs_volinfo");
    if (bytesAt(data, len, 0, "H+", 2) || bytesAt(data, len, 0, "HX", 2))
        return decodeHexTemplate(data, len, "hfsplus_header");
    if (bytesAt(data, len, 3, "EXFAT   ", 8))
        return decodeHexTemplate(data, len, "exfat_boot");
    if (bytesAt(data, len, 3, "-FVE-FS-", 8))
        return decodeHexTemplate(data, len, "bitlocker_fve");
    if (bytesAt(data, len, 0, "EFI PART", 8))
        return decodeHexTemplate(data, len, "gpt");
    if (len >= 0x40 && bytesAt(data, len, 0, "MZ", 2)) {
        const uint32_t peOff = le32(data + 0x3C);
        if (peOff + 4 <= len && bytesAt(data, len, peOff, "PE\0\0", 4))
            return decodeHexTemplate(data, len, "pe");
    }
    if (len >= 1376 && (le32(data + 1372) == 0x19540119u || le32(data + 1372) == 0x00011954u))
        return decodeHexTemplate(data, len, "ufs_superblock");
    if (len >= 96 && le32(data) == 0xF2F52010u && le32(data + 16) == 12u)
        return decodeHexTemplate(data, len, "f2fs_superblock");
    if (len >= 58 && le16(data + 56) == 0xEF53)
        return decodeHexTemplate(data, len, "ext4_superblock");
    if (bytesAt(data, len, 82, "FAT32   ", 8))
        return decodeHexTemplate(data, len, "fat32_bpb");
    if (len >= 512 && data[510] == 0x55 && data[511] == 0xAA)
        return decodeHexTemplate(data, len, "mbr");
    return {};
}

namespace {

std::string jsonEscape(const std::string& in)
{
    std::string out;
    out.reserve(in.size() + 2);
    for (const char c : in) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (static_cast<unsigned char>(c) < 0x20) {
                char esc[8];
                std::snprintf(esc, sizeof esc, "\\u%04x", c);
                out += esc;
            } else {
                out += c;
            }
        }
    }
    return out;
}

} // namespace

std::string hexTemplateToJson(const HexTemplateResult& result)
{
    std::string out = "{\"template\":\"";
    out += jsonEscape(result.templateName);
    out += "\",\"fields\":[";
    bool first = true;
    for (const HexTemplateField& field : result.fields) {
        if (!first) out += ',';
        first = false;
        char head[160];
        std::snprintf(head, sizeof head, "{\"name\":\"%s\",\"offset\":%u,\"length\":%u,\"hex\":\"%s\",\"value\":\"",
                      jsonEscape(field.name).c_str(), field.offset, field.length,
                      jsonEscape(field.rawHex).c_str());
        out += head;
        out += jsonEscape(field.decoded);
        out += "\"}";
    }
    out += "]}";
    return out;
}

} // namespace byteback
