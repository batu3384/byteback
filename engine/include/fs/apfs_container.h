#pragma once

#include "byteback_fs.h"
#include "byteback_io.h"
#include <atomic>
#include <cstdint>

namespace byteback {

// Walk an APFS container: NXSB (block size + nx_fs_oid[100]), APSB volumes,
// btree-leaf dir records (source=apfs_file, discovery-only) and file extents
// (source=apfs_extent, recoverable runs). Superblock/btree probe is the first
// 256 container blocks plus nx_fs_oid — not a full-container sequential walk.
bool walkApfsContainer(DiskReader& reader, uint64_t partitionOffsetBytes,
                       uint64_t partitionSizeBytes,
                       FileSystemParser::FileRecordCallback callback,
                       std::atomic<bool>* isRunning);

inline constexpr const char* kApfsNxsbUnreadPath = "/apfs-nxsb-unread/";
inline constexpr const char* kApfsNxsbUnreadSource = "apfs_nxsb_unread";
inline constexpr const char* kApfsBlockUnreadPath = "/apfs-block-unread/";
inline constexpr const char* kApfsBlockUnreadSource = "apfs_block_unread";
inline constexpr const char* kApfsLinearUnreadPath = "/apfs-linear-unread/";
inline constexpr const char* kApfsLinearUnreadSource = "apfs_linear_unread";
inline constexpr const char* kApfsCatalogUnreadPath = "/apfs-catalog-unread/";
inline constexpr const char* kApfsCatalogUnreadSource = "apfs_catalog_unread";
inline constexpr const char* kApfsOmapDeletedSource = "apfs_omap_deleted";

// APFS FileVault2 software-encryption unlock chain. Reads the container
// keybag (nx_keylocker), locates the volume keybag through the volume's
// unlock records, then tries every KEK record against the password.
// On success vekOut carries the 32-byte AES-XTS volume encryption key.
// volumeUuid selects which APFS volume inside the container; pass the
// APSB apfs_vol_uuid. Returns false for a wrong password, missing keybag
// records, or hardware-encrypted (T2/SEP) volumes which cannot unlock
// off-device.
bool unlockApfsVolumeWithPassword(DiskReader& reader, uint64_t containerOffsetBytes,
                                  uint32_t blockSize, const uint8_t containerUuid[16],
                                  const uint8_t volumeUuid[16], const char* password,
                                  uint8_t vekOut[32]);

// Probe helper for scan/unlock plumbing: true when the APSB at this offset
// marks the volume software-encrypted (APFS_FS_ONEKEY) and fills the volume
// uuid for the unlock chain.
bool probeApfsVolumeEncryption(DiskReader& reader, uint64_t apsbOffsetBytes,
                               bool& encryptedOut, uint8_t volumeUuidOut[16]);

// Container-level unlock for the scan session: discovers volume superblocks
// in the container, tries the password against every software-encrypted
// volume and returns the first VEK that unwraps. vekOut carries the 32-byte
// AES-XTS key on success. Single-VEK scope: on macOS Catalina+ only the
// Data volume is FileVault-encrypted in the dominant real-world layout, so
// one VEK per scan covers it; containers with several encrypted volumes
// decrypt the first matching volume and degrade the rest to empty catalogs.
bool unlockApfsContainerWithPassword(DiskReader& reader, uint64_t containerOffsetBytes,
                                     const char* password, uint8_t vekOut[32]);

// Apple Fusion Drive (2-device APFS Tier-0 SSD + Tier-1 HDD container):
// maps container logical block addresses across SSD (Tier-0) and HDD (Tier-1)
// honoring the APFS Fusion Middle Tree (nx_fusion_mt_oid @1376) extent redirections.
std::shared_ptr<VirtualVolume> assembleApfsFusionVolume(
    std::shared_ptr<DiskReader> ssdTier0, std::shared_ptr<DiskReader> hddTier1,
    std::string& errOut);

std::shared_ptr<VirtualVolume> assembleApfsFusionFromEvidencePaths(
    const std::string& ssdPath, const std::string& hddPath, std::string& errOut);

} // namespace byteback
