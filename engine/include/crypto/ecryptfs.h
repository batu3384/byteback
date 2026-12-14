#pragma once

// Linux eCryptFS (fs/ecryptfs — Synology/QNAP/Ubuntu encrypted shared folders)
// read-only decryption & virtual folder assembly.
//
// Follows Linux kernel fs/ecryptfs on-disk format:
//   - File header (4096/8192 B): le64 plaintext size @0, marker 0x3C81B7F5 @8,
//     RFC 2440 Tag-3 passphrase-encrypted FEK packet (or direct FEKEK unwrap)
//   - Passphrase KDF: 65536-round SHA-512(salt[8] || passphrase)
//   - Per-extent (4096 B) AES-128/256-CBC decryption with IV = MD5(rootIv || extOff_le64)
//   - Encrypted filenames: "ECRYPTFS_FNEK_ENCRYPTED.<modified-base64>" -> AES-ECB decrypt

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

struct FileHeader {
    uint64_t plaintextSize = 0;
    uint32_t headerSize = kExtentSize;
    uint8_t cipherCode = 7; // 7=AES-128, 8=AES-192, 9=AES-256
    uint8_t salt[8]{};
    uint8_t rootIv[8]{};
    std::vector<uint8_t> encryptedFek;
    bool hasTag3 = false;
};

// Detect whether a file buffer begins with a valid eCryptFS header (0x3C81B7F5 marker).
bool isEcryptFsFileHeader(const uint8_t* data, size_t len);

// Detect whether a host directory contains eCryptFS encrypted filenames or file headers.
bool isEcryptFsDirectory(const std::string& dirPath);

// Parse an eCryptFS file header (size, marker, Tag-3 salt/cipher/encrypted FEK, root IV).
bool parseFileHeader(const uint8_t* data, size_t len, FileHeader& out);

// Derive an eCryptFS FEKEK (16 or 32 bytes) from passphrase + 8-byte salt using
// iterated SHA-512 (default 65536 rounds, or raw 32/64-char hex mount key).
bool deriveFekek(const std::string& passphrase, const uint8_t salt[8],
                 size_t keyBytes, std::vector<uint8_t>& keyOut,
                 uint32_t rounds = kDefaultKdfRounds);

// Decrypt an "ECRYPTFS_FNEK_ENCRYPTED.<b64>" filename using the FNEK (16/24/32 B).
bool decryptFilename(const std::string& encName, const uint8_t* fnek, size_t fnekLen,
                     std::string& plainNameOut);

// Decrypt a complete eCryptFS file buffer using the passphrase or raw hex FEKEK.
bool decryptFileBuffer(const uint8_t* encData, size_t encLen,
                       const std::string& secret, std::vector<uint8_t>& plainOut,
                       std::string& errOut, uint32_t kdfRounds = kDefaultKdfRounds);

// Assemble an eCryptFS directory as a read-only virtual ISO-9660/Joliet volume
// ("ecryptfs:<dir>") with filenames and file contents decrypted on the fly.
std::shared_ptr<VirtualVolume> assembleEcryptFsVolume(const std::string& dirPath,
                                                      const std::string& secret,
                                                      std::string& errOut);

} // namespace ecryptfs
} // namespace byteback
