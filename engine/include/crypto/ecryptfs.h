#pragma once

// Linux eCryptFS (fs/ecryptfs — Synology/QNAP/Ubuntu encrypted shared folders)
// read-only decryption & streaming on-demand virtual volume assembly.
//
// Follows Linux kernel fs/ecryptfs on-disk format (fs/ecryptfs/crypto.c, keystore.c):
//   - File header (4096/8192 B):
//       +0..+7:   big-endian uint64 plaintext file size
//       +8..+15:  8-byte marker (be32 m1, be32 m2 where (m1 ^ m2) == 0x3C81B7F5)
//       +16..+19: big-endian uint32 flags (version byte << 24 | ECRYPTFS_ENCRYPTED | ECRYPTFS_ENABLE_HMAC)
//       +20..+25: optional kernel v3 header_metadata (be32 extent_size, be16 num_header_extents)
//       +20/+26+: RFC 2440 packet list: Tag-3 (0x8C), Tag-11 (0xED), Tag-1 (0x85)
//   - Passphrase KDF: 65536-round SHA-512(salt[8] || passphrase)
//   - Root IV: MD5(FEK)[0..7] (never stored in header)
//   - Per-extent (4096 B) AES-128/192/256-CBC decryption with IV = MD5(rootIv || extIndex_le64)
//   - Encrypted filenames: "ECRYPTFS_FNEK_ENCRYPTED.<portable-base64>" -> Tag-70 packet
//     decrypted with AES-CBC (zero 16-byte IV) and verified signature & prefix delimiter.

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace byteback {

class VirtualVolume;

namespace ecryptfs {

constexpr uint32_t kMarkerMagic = 0x3C81B7F5u;
constexpr uint32_t kDefaultKdfRounds = 65536u;
constexpr size_t kExtentSize = 4096u;
constexpr const char kFnekPrefix[] = "ECRYPTFS_FNEK_ENCRYPTED.";

// Linux kernel fs/ecryptfs/ecryptfs_kernel.h header flags
constexpr uint32_t kFlagEnableHmac = 0x00000001u;
constexpr uint32_t kFlagEncrypted = 0x00000002u;
constexpr uint32_t kFlagMetadataInXattr = 0x00000008u;
constexpr uint8_t kFileVersion = 0x03u;

// RFC 2440 / eCryptFS packet tags
constexpr uint8_t kTag1Packet = 0x85u;
constexpr uint8_t kTag3Packet = 0x8Cu;
constexpr uint8_t kTag11Packet = 0xEDu;
constexpr uint8_t kTag70Packet = 0x70u;

// RFC 2440 symmetric cipher codes
constexpr uint8_t kCipherAes128 = 7u;
constexpr uint8_t kCipherAes192 = 8u;
constexpr uint8_t kCipherAes256 = 9u;

struct FileHeader {
    uint64_t plaintextSize = 0;
    uint32_t flags = 0;
    uint8_t fileVersion = 0;
    uint32_t extentSize = static_cast<uint32_t>(kExtentSize);
    uint32_t headerSize = static_cast<uint32_t>(kExtentSize);
    uint8_t cipherCode = kCipherAes128; // 7=AES-128, 8=AES-192, 9=AES-256
    uint8_t s2kType = 0x03u;
    uint8_t s2kHashAlg = 10u; // 10=SHA-512, 8=SHA-256, 1=MD5
    uint8_t s2kCountOctet = 0x60u;
    uint8_t salt[8]{};
    uint8_t rootIv[8]{}; // Computed as MD5(FEK)[0..7] once FEK is unwrapped
    std::vector<uint8_t> encryptedFek;
    bool hasTag3 = false;
    bool hasTag11 = false;
    uint8_t tag11Signature[8]{};
    bool hasTag1 = false;
    uint8_t tag1KeySig[8]{};
    uint8_t tag1PubkeyAlgo = 0;
    std::vector<uint8_t> tag1EncryptedFek;
};

// Detect whether a file buffer begins with a valid eCryptFS header:
// (rdBe32(data + 8) ^ rdBe32(data + 12)) == 0x3C81B7F5 and valid kernel flags at +16..+19.
bool isEcryptFsFileHeader(const uint8_t* data, size_t len);

// Detect whether a host directory contains eCryptFS encrypted filenames or file headers.
bool isEcryptFsDirectory(const std::string& dirPath);

// Parse an eCryptFS file header (big-endian size, XOR marker, flags, extent metadata,
// and RFC 2440 Tag-3 / Tag-11 / Tag-1 packet list).
bool parseFileHeader(const uint8_t* data, size_t len, FileHeader& out);

// Derive the 8-byte eCryptFS root IV from the unwrapped FEK: MD5(FEK)[0..7].
void deriveRootIv(const uint8_t* fek, size_t fekLen, uint8_t rootIvOut[8]);

// Compute the 8-byte binary key signature: SHA-512(key)[0..7].
void computeKeySignature(const uint8_t* key, size_t keyLen, uint8_t sigOut[8]);

// Derive an eCryptFS FEKEK/FNEK (16, 24, or 32 bytes) from passphrase + 8-byte salt using
// iterated SHA-512 (default 65536 rounds, or raw 32/48/64-char hex mount key).
bool deriveFekek(const std::string& passphrase, const uint8_t salt[8],
                 size_t keyBytes, std::vector<uint8_t>& keyOut,
                 uint32_t rounds = kDefaultKdfRounds);

// Decrypt an "ECRYPTFS_FNEK_ENCRYPTED.<portable-b64>" Tag-70 filename using FNEK (16/24/32 B)
// with AES-CBC (zero 16-byte IV), verifying FNEK signature, cipher code, and prefix delimiter.
bool decryptFilename(const std::string& encName, const uint8_t* fnek, size_t fnekLen,
                     std::string& plainNameOut, const uint8_t* expectedSig = nullptr);

// Encode a plaintext filename into a real-spec Tag-70 "ECRYPTFS_FNEK_ENCRYPTED.<portable-b64>"
// filename encrypted with AES-CBC (zero 16-byte IV).
bool encodeTag70Filename(const std::string& plainName, const uint8_t* fnek, size_t fnekLen,
                         std::string& encNameOut, const uint8_t* sigOverride = nullptr);

// Decrypt a complete eCryptFS file buffer using the passphrase or raw hex FEKEK.
// Fails closed if the passphrase/key does not match Tag-3/Tag-11 verification.
bool decryptFileBuffer(const uint8_t* encData, size_t encLen,
                       const std::string& secret, std::vector<uint8_t>& plainOut,
                       std::string& errOut, uint32_t kdfRounds = kDefaultKdfRounds);

// Assemble an eCryptFS directory as a streaming, on-demand read-only virtual ISO-9660/Joliet
// volume ("ecryptfs:<dir>") preserving full subdirectory hierarchy and decrypting only
// requested 4 KiB extents inside read() with zero full-file RAM buffering.
std::shared_ptr<VirtualVolume> assembleEcryptFsVolume(const std::string& dirPath,
                                                      const std::string& secret,
                                                      std::string& errOut,
                                                      uint32_t kdfRounds = kDefaultKdfRounds);

} // namespace ecryptfs
} // namespace byteback
