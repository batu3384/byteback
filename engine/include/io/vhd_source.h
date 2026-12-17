#pragma once

#include <cstdint>
#include <cstddef>
#include <memory>
#include <string>
#include <vector>

namespace byteback {

class ByteSource;

// Connectix VHD, VHDX (parent locator relative path), sparse/zlib VMDK, VDI, QCOW2, UDIF DMG.
// Fixed/Dynamic VHD & VHDX support streaming random-access ByteSource without the 64 MiB cap.
std::vector<uint8_t> wrapFixedVhd(const std::vector<uint8_t>& payload);
std::vector<uint8_t> wrapDynamicVhd(const std::vector<uint8_t>& payload,
                                    const std::string& parentRelative = {});
std::vector<uint8_t> wrapVhdx(const std::vector<uint8_t>& payload, bool hasParent = false,
                              const std::string& parentRelative = {});
std::vector<uint8_t> wrapVmdk(const std::vector<uint8_t>& payload, bool hasParent = false,
                              bool compressed = false, const std::string& parentRelative = {});
std::vector<uint8_t> wrapVdi(const std::vector<uint8_t>& payload, bool differencing = false);
std::vector<uint8_t> wrapQcow2(const std::vector<uint8_t>& payload, bool hasBacking = false,
                               bool compressed = false, const std::string& backingRelative = {});
std::vector<uint8_t> wrapDmg(const std::vector<uint8_t>& payload, uint32_t blockType = 1,
                             bool encrypted = false);
bool isEncryptedDmg(const uint8_t* head, size_t len);
bool extractEncryptedDmgPayload(const uint8_t* image, size_t n, const std::string& password,
                                std::vector<uint8_t>& payload, std::string& err);
bool extractVhdPayload(const uint8_t* image, size_t n, std::vector<uint8_t>& payload,
                       std::string& err, const std::string& imagePath = {});
bool extractVhdFile(const std::string& path, std::vector<uint8_t>& payload, std::string& err);
// Streaming random-access reader for VHD, VHDX, VMDK (sparse & text-descriptor),
// VDI, QCOW2, and UDIF DMG (no 64 MiB cap).
// When outSectorSize is non-null, writes the container's logical sector size (4096 for 4Kn VHDX, 512 otherwise).
// Returns nullptr with empty err when the file requires the fallback extractVhdFile() path.
std::unique_ptr<ByteSource> openVirtualDiskByteSource(const std::string& path, std::string& err,
                                                      uint32_t* outSectorSize = nullptr);
// Streaming random-access reader for v2 encrypted DMG (encrcdsa); unwraps keyblob and
// decrypts chunks on demand (wrapping inner UDIF koly stream when present, no 64 MiB cap).
std::unique_ptr<ByteSource> openEncryptedDmgByteSource(const std::string& path,
                                                       const std::string& password,
                                                       std::string& err);
inline bool extractFixedVhdPayload(const uint8_t* image, size_t n, std::vector<uint8_t>& payload,
                                   std::string& err) {
    return extractVhdPayload(image, n, payload, err);
}

} // namespace byteback
