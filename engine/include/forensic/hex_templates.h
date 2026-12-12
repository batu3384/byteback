#ifndef BYTEBACK_HEX_TEMPLATES_H
#define BYTEBACK_HEX_TEMPLATES_H

#include <cstdint>
#include <string>
#include <vector>

namespace byteback {

struct HexTemplateField {
    std::string name;
    uint32_t offset = 0;
    uint32_t length = 0;
    std::string rawHex;   // hex dump of the raw bytes (up to 32 bytes)
    std::string decoded;  // plain decoded value
};

struct HexTemplateResult {
    bool matched = false;
    std::string templateName; // canonical name, e.g. "ntfs_boot"
    std::vector<HexTemplateField> fields;
};

// Decodes the structure template `templateName` at the start of data.
// Supported names: mbr, gpt, ntfs_boot, mft_record, fat32_bpb, exfat_boot,
// ext4_superblock, xfs_superblock, btrfs_superblock, apfs_nxsb, bitlocker_fve,
// luks, pe, elf. Unknown names return an unmatched result.
HexTemplateResult decodeHexTemplate(const uint8_t* data, uint32_t len,
                                    const char* templateName);

// Probes the data against every known signature and decodes the best match.
// Returns an unmatched result when nothing is recognized.
HexTemplateResult detectHexTemplate(const uint8_t* data, uint32_t len);

// Serializes a decode result as JSON:
// {"template":"ntfs_boot","fields":[{"name","offset","length","hex","value"}]}
std::string hexTemplateToJson(const HexTemplateResult& result);

} // namespace byteback

#endif // BYTEBACK_HEX_TEMPLATES_H
