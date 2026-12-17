#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace byteback {

class ByteSource;

/** RAM expand cap for legacy in-memory VMDK/VDI/QCOW2/differencing attach. */
constexpr uint64_t kVhdFamilyMaxExpandBytes = 64ull << 20;
constexpr size_t kMaxVirtualDiskChainDepth = 32;

bool extractVhdFile(const std::string& path, std::vector<uint8_t>& payload, std::string& err);
bool extractVhdFileDepth(const std::string& path, std::vector<uint8_t>& payload, std::string& err,
                         std::vector<std::string>& visited);
bool extractVhdxPayload(const uint8_t* image, size_t n, std::vector<uint8_t>& payload,
                        std::string& err, const std::string& imagePath,
                        std::vector<std::string>& visited);
std::unique_ptr<ByteSource> openVhdxByteSource(const std::string& path, std::string& err,
                                               uint32_t* outSectorSize = nullptr);
std::unique_ptr<ByteSource> openVhdxByteSourceDepth(const std::string& path, std::string& err,
                                                    std::vector<std::string>& visited,
                                                    uint32_t* outSectorSize = nullptr);
std::unique_ptr<ByteSource> openVirtualDiskByteSourceDepth(const std::string& path,
                                                           std::string& err,
                                                           std::vector<std::string>& visited,
                                                           uint32_t* outSectorSize = nullptr);

} // namespace byteback
