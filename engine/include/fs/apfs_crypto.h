#pragma once

// APFS FileVault2 software-encryption keybag chain (Apple APFS reference,
// libfsapfs/apfs-fuse cross-checked):
//
//   container keybag (nx_keylocker prange, AES-XTS-128 keyed uuid||uuid)
//     KB_TAG_VOLUME_KEY(2)            -> wrapped VEK (DER VEKBLOB)
//     KB_TAG_VOLUME_UNLOCK_RECORDS(3) -> prange_t of the volume keybag
//   volume keybag (AES-XTS-128 keyed volume uuid||uuid)
//     KB_TAG_VOLUME_UNLOCK_RECORDS(3) -> wrapped KEK (DER KEKBLOB, per user/recovery)
//
// unlock: PBKDF2-HMAC-SHA256(password, salt, iter) -> RFC3394 unwrap KEK
//         -> RFC3394 unwrap VEK. CoreStorage-migrated 128-bit VEKs extend to
//         the 256-bit XTS key via SHA256(vek||uuid)[0:16].

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace byteback {
namespace apfs {

constexpr uint16_t kKbTagVolumeKey = 2;
constexpr uint16_t kKbTagVolumeUnlockRecords = 3;
constexpr uint16_t kKbTagVolumePassphraseHint = 4;

struct KeybagEntry {
    uint8_t uuid[16]{};
    uint16_t tag = 0;
    std::vector<uint8_t> data;
};

// Parse keybag entries from decrypted keybag bytes starting at the object
// header (obj_phys 32 B + kb_locker 16 B header). Returns false when the
// block is not a well-formed keybag object.
bool parseKeybag(const uint8_t* data, size_t size, std::vector<KeybagEntry>& out);

// AES-XTS-128 keybag decryption: key = uuid || uuid, tweak = 512-byte sector
// number relative to container start (unit size always 512 even on 4k media).
void decryptKeybagBlocks(uint8_t* data, size_t size, uint64_t startBlock,
                         uint32_t blockSize, const uint8_t uuid[16]);
void encryptKeybagBlocks(uint8_t* data, size_t size, uint64_t startBlock,
                         uint32_t blockSize, const uint8_t uuid[16]); // tests/fixtures

struct KekBlob {
    uint8_t uuid[16]{};
    uint64_t flags = 0;
    std::vector<uint8_t> wrappedKek; // RFC3394 blob (24 or 40 bytes)
    uint64_t iterations = 0;
    uint8_t salt[16]{};
};
struct VekBlob {
    uint8_t uuid[16]{};
    uint64_t flags = 0;
    std::vector<uint8_t> wrappedVek;
};

// DER decode of the KEKBLOB/VEKBLOB ASN.1 packed objects stored in keybag
// entry keydata. HMAC mismatch is tolerated (logged upstream) — RFC3394's
// ICV already authenticates the unwrap.
bool decodeKekBlob(const uint8_t* der, size_t len, KekBlob& out);
bool decodeVekBlob(const uint8_t* der, size_t len, VekBlob& out);

// PBKDF2-HMAC-SHA256(password, salt, iter) -> RFC3394 unwrap KEK.
// kekOut receives 16 or 32 bytes; returns false when the password is wrong
// for this record.
bool unwrapKekWithPassword(const std::string& password, const KekBlob& blob,
                           uint8_t kekOut[32], size_t& kekLenOut);

// RFC3394 unwrap VEK with the KEK. CoreStorage-flagged 128-bit VEKs extend
// to the 256-bit XTS key via SHA256(vek[0:16] || uuid)[0:16]. vekOut is
// always the full 32-byte XTS key on success.
bool unwrapVek(const VekBlob& blob, const uint8_t* kek, size_t kekLen, uint8_t vekOut[32]);

// Convenience encoder for fixtures/tests: build the DER KEKBLOB/VEKBLOB.
std::vector<uint8_t> encodeKekBlob(const KekBlob& blob);
std::vector<uint8_t> encodeVekBlob(const VekBlob& blob);

} // namespace apfs
} // namespace byteback
