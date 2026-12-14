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
// Streaming random-access reader for Fixed/Dynamic VHD and Fixed/Dynamic VHDX (no 64 MiB cap).
// Returns nullptr with empty err when the file requires the fallback extractVhdFile() path.
std::unique_ptr<ByteSource> openVirtualDiskByteSource(const std::string& path, std::string& err);
inline bool extractFixedVhdPayload(const uint8_t* image, size_t n, std::vector<uint8_t>& payload,
                                   std::string& err) {
    return extractVhdPayload(image, n, payload, err);
}

} // namespace byteback
