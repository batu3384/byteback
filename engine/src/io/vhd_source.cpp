#include "io/vhd_source.h"
#include "io/vhd_source_internal.h"
#include "fs/refs_integrity.h"
#include "io/byte_source.h"
#include "recovery/path_util.h"
#include "zlib.h"
#define NOMINMAX
#include "bzlib.h"
#include <mbedtls/aes.h>
#include <mbedtls/des.h>
#include <mbedtls/md.h>
#include <mbedtls/pkcs5.h>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <list>
#include <string>
#include <unordered_map>
#include <vector>

namespace byteback {
namespace {

constexpr size_t kVhdFooter = 512;
constexpr size_t kDynHeader = 1024;
constexpr uint32_t kVhdTypeFixed = 2;
constexpr uint32_t kVhdTypeDynamic = 3;
constexpr uint32_t kVhdTypeDifferencing = 4;
constexpr uint32_t kDynBlockSize = 65536;
constexpr size_t k1MiB = 1u << 20;
constexpr size_t k64KiB = 64u << 10;

void writeBe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8);
    p[3] = static_cast<uint8_t>(v);
}

void writeBe64(uint8_t* p, uint64_t v) {
    writeBe32(p, static_cast<uint32_t>(v >> 32));
    writeBe32(p + 4, static_cast<uint32_t>(v));
}

uint32_t readBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | static_cast<uint32_t>(p[3]);
}

uint64_t readBe64(const uint8_t* p) {
    return (static_cast<uint64_t>(readBe32(p)) << 32) | readBe32(p + 4);
}

void writeLe16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
}

void writeLe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v);
    p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16);
    p[3] = static_cast<uint8_t>(v >> 24);
}

void writeLe64(uint8_t* p, uint64_t v) {
    writeLe32(p, static_cast<uint32_t>(v));
    writeLe32(p + 4, static_cast<uint32_t>(v >> 32));
}

uint16_t readLe16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

uint32_t readLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t readLe64(const uint8_t* p) {
    return static_cast<uint64_t>(readLe32(p)) | (static_cast<uint64_t>(readLe32(p + 4)) << 32);
}

uint32_t onesComplementSum(const uint8_t* p, size_t n, size_t skipOff, size_t skipLen) {
    uint32_t sum = 0;
    for (size_t i = 0; i < n; ++i) {
        if (i >= skipOff && i < skipOff + skipLen) continue;
        sum += p[i];
    }
    return ~sum;
}

void writeCrc32c(uint8_t* p, size_t n, size_t crcOff) {
    std::memset(p + crcOff, 0, 4);
    writeLe32(p + crcOff, refsCrc32c(p, n));
}

bool crc32cOk(const uint8_t* p, size_t n, size_t crcOff) {
    std::vector<uint8_t> tmp(p, p + n);
    std::memset(tmp.data() + crcOff, 0, 4);
    return readLe32(p + crcOff) == refsCrc32c(tmp.data(), n);
}

void writeFooter(uint8_t* f, uint64_t virtualSize, uint32_t diskType, uint64_t dataOffset) {
    std::memset(f, 0, kVhdFooter);
    std::memcpy(f, "conectix", 8);
    writeBe32(f + 8, 2);
    writeBe32(f + 0x0C, 0x00010000);
    writeBe64(f + 0x10, dataOffset);
    std::memcpy(f + 0x1C, "bytb", 4);
    writeBe64(f + 0x28, virtualSize);
    writeBe64(f + 0x30, virtualSize);
    writeBe32(f + 0x3C, diskType);
    writeBe32(f + 0x40, onesComplementSum(f, kVhdFooter, 0x40, 4));
}


bool descriptorHasParent(const uint8_t* d, size_t n) {
    const char key[] = "parentCID=";
    const size_t klen = sizeof(key) - 1;
    if (!d || n < klen + 8) return false;
    for (size_t i = 0; i + klen + 8 <= n; ++i) {
        if (std::memcmp(d + i, key, klen) != 0) continue;
        uint32_t cid = 0;
        bool ok = true;
        for (int j = 0; j < 8; ++j) {
            const unsigned char c = d[i + klen + static_cast<size_t>(j)];
            cid <<= 4;
            if (c >= '0' && c <= '9') cid |= static_cast<uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') cid |= static_cast<uint32_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') cid |= static_cast<uint32_t>(c - 'A' + 10);
            else {
                ok = false;
                break;
            }
        }
        if (ok && cid != 0xFFFFFFFFu) return true;
    }
    return false;
}

bool descriptorParentHint(const uint8_t* d, size_t n, std::string& hint) {
    hint.clear();
    const char key[] = "parentFileNameHint=\"";
    const size_t klen = sizeof(key) - 1;
    if (!d || n < klen + 1) return false;
    for (size_t i = 0; i + klen < n; ++i) {
        if (std::memcmp(d + i, key, klen) != 0) continue;
        std::string s;
        for (size_t j = i + klen; j < n; ++j) {
            if (d[j] == '"') {
                hint = std::move(s);
                return !hint.empty();
            }
            if (d[j] < 32) return false;
            s.push_back(static_cast<char>(d[j]));
            if (s.size() > 255) return false;
        }
        return false;
    }
    return false;
}

bool extractVmdkPayload(const uint8_t* image, size_t n, std::vector<uint8_t>& payload,
                        std::string& err, const std::string& imagePath,
                        std::vector<std::string>& visited) {
    payload.clear();
    if (!image || n < 512 || std::memcmp(image, "KDMV", 4) != 0) {
        err = "not a VMDK sparse header";
        return false;
    }
    const uint32_t version = readLe32(image + 4);
    const uint32_t flags = readLe32(image + 8);
    const uint64_t capacity = readLe64(image + 12);
    const uint64_t grainSize = readLe64(image + 20);
    const uint64_t descOff = readLe64(image + 28);
    const uint64_t descSize = readLe64(image + 36);
    const uint32_t gtesPerGt = readLe32(image + 44);
    uint64_t gdOff = readLe64(image + 56);
    const uint16_t compress = readLe16(image + 77);
    if (version < 1 || version > 3) {
        err = "unsupported VMDK version";
        return false;
    }
    if (compress > 1) {
        err = "unsupported VMDK compress algorithm";
        return false;
    }
    const bool zipped = ((flags & (1u << 16)) != 0) || compress != 0;
    if (capacity == 0 || grainSize == 0 || grainSize > 2048 || (grainSize & (grainSize - 1)) != 0) {
        err = "invalid VMDK grain size";
        return false;
    }
    if (gtesPerGt == 0 || gtesPerGt > 512) {
        err = "invalid VMDK grain table";
        return false;
    }
    if (capacity > UINT64_MAX / 512) {
        err = "VMDK capacity overflow";
        return false;
    }
    const uint64_t virtBytes = capacity * 512;
    if (virtBytes > kVhdFamilyMaxExpandBytes) {
        err = "VMDK virtual size exceeds 64 MiB cap";
        return false;
    }
    if (descSize > 0 && descOff > 0) {
        if (descSize > UINT64_MAX / 512 || descOff > UINT64_MAX / 512) {
            err = "VMDK descriptor out of range";
            return false;
        }
        const uint64_t descBytes = descSize * 512;
        const uint64_t descByteOff = descOff * 512;
        if (descByteOff > n || descBytes > n - descByteOff) {
            err = "VMDK descriptor out of range";
            return false;
        }
        if (descriptorHasParent(image + static_cast<size_t>(descByteOff),
                                static_cast<size_t>(descBytes))) {
            if (imagePath.empty()) {
                err = "VMDK parent / differencing not supported";
                return false;
            }
            std::string hint;
            if (!descriptorParentHint(image + static_cast<size_t>(descByteOff),
                                      static_cast<size_t>(descBytes), hint) ||
                hint == "." || hint == ".." ||
                hint.find('\\') != std::string::npos || hint.find('/') != std::string::npos ||
                hint.find(':') != std::string::npos) {
                err = "VMDK parentFileNameHint invalid";
                return false;
            }
            const std::string parentPath =
                pathToUtf8(utf8Path(imagePath).parent_path() / utf8Path(hint));
            if (parentPath.empty() || isHttpUrl(parentPath) || parentPath == imagePath) {
                err = "VMDK parent path invalid";
                return false;
            }
            if (!extractVhdFileDepth(parentPath, payload, err, visited)) return false;
        }
    }
    const uint64_t numGrains = (capacity + grainSize - 1) / grainSize;
    const uint64_t numGts = (numGrains + gtesPerGt - 1) / gtesPerGt;
    if (numGts == 0 || numGts > 4096) {
        err = "invalid VMDK grain directory";
        return false;
    }
    // StreamOptimized VMDK (OVA/ESXi): gdOffset == UINT64_MAX (GD_AT_END) stores
    // the real SparseExtentHeader in the second-to-last 512B sector (before EOS marker).
    if (gdOff == UINT64_MAX && n >= 1536) {
        for (size_t back = 1024; back <= 2048 && back <= n; back += 512) {
            const uint8_t* ftr = image + (n - back);
            if (std::memcmp(ftr, "KDMV", 4) == 0) {
                const uint64_t ftrGd = readLe64(ftr + 56);
                if (ftrGd > 0 && ftrGd != UINT64_MAX) {
                    gdOff = ftrGd;
                    break;
                }
            }
        }
    }
    if (gdOff > UINT64_MAX / 512) {
        err = "VMDK grain directory out of range";
        return false;
    }
    const uint64_t gdByteOff = gdOff * 512;
    const uint64_t gdBytes = numGts * 4;
    if (gdOff == 0 || gdByteOff > n || gdBytes > n - gdByteOff) {
        err = "VMDK grain directory out of range";
        return false;
    }
    if (payload.empty()) payload.assign(static_cast<size_t>(virtBytes), 0);
    if (payload.size() != virtBytes) {
        err = "VMDK parent virtual size mismatch";
        payload.clear();
        return false;
    }
    const uint8_t* gd = image + static_cast<size_t>(gdByteOff);
    const uint64_t grainBytes = grainSize * 512;
    for (uint64_t gtIndex = 0; gtIndex < numGts; ++gtIndex) {
        const uint32_t gtSector = readLe32(gd + static_cast<size_t>(gtIndex) * 4);
        if (gtSector == 0) continue;
        const uint64_t gtOff = static_cast<uint64_t>(gtSector) * 512;
        const uint64_t gtBytes = static_cast<uint64_t>(gtesPerGt) * 4;
        if (gtOff > n || gtBytes > n - gtOff) {
            err = "VMDK grain table out of range";
            payload.clear();
            return false;
        }
        const uint8_t* gt = image + static_cast<size_t>(gtOff);
        for (uint32_t gte = 0; gte < gtesPerGt; ++gte) {
            const uint64_t grainIndex = gtIndex * gtesPerGt + gte;
            if (grainIndex >= numGrains) break;
            const uint32_t grainSector = readLe32(gt + static_cast<size_t>(gte) * 4);
            if (grainSector == 0) continue;
            const uint64_t dstOff = grainIndex * grainBytes;
            const size_t chunk = static_cast<size_t>(std::min(grainBytes, virtBytes - dstOff));
            // VMDK v2/v3 zero-grain sentinel (flags bit 17): grainSector == 1 means explicit zeros.
            if (grainSector == 1 && (flags & (1u << 17)) != 0) {
                std::memset(payload.data() + static_cast<size_t>(dstOff), 0, chunk);
                continue;
            }
            const uint64_t srcOff = static_cast<uint64_t>(grainSector) * 512;
            if (srcOff > n) {
                err = "VMDK grain out of range";
                payload.clear();
                return false;
            }
            if (!zipped) {
                if (chunk > n - srcOff) {
                    err = "VMDK grain out of range";
                    payload.clear();
                    return false;
                }
                std::memcpy(payload.data() + static_cast<size_t>(dstOff),
                            image + static_cast<size_t>(srcOff), chunk);
                continue;
            }
            if (n - srcOff < 12) {
                err = "VMDK compressed grain marker truncated";
                payload.clear();
                return false;
            }
            const uint32_t zlen = readLe32(image + static_cast<size_t>(srcOff) + 8);
            if (zlen == 0 || zlen > grainBytes * 2 || 12ull + zlen > n - srcOff) {
                err = "VMDK compressed grain out of range";
                payload.clear();
                return false;
            }
            z_stream zs;
            std::memset(&zs, 0, sizeof(zs));
            if (inflateInit(&zs) != Z_OK) {
                err = "VMDK compressed grain inflate init failed";
                payload.clear();
                return false;
            }
            std::vector<uint8_t> plain(static_cast<size_t>(grainBytes), 0);
            zs.next_in = const_cast<Bytef*>(image + static_cast<size_t>(srcOff) + 12);
            zs.avail_in = zlen;
            zs.next_out = plain.data();
            zs.avail_out = static_cast<uInt>(plain.size());
            const int rc = inflate(&zs, Z_FINISH);
            inflateEnd(&zs);
            if (rc != Z_STREAM_END) {
                err = "VMDK compressed grain inflate failed";
                payload.clear();
                return false;
            }
            std::memcpy(payload.data() + static_cast<size_t>(dstOff), plain.data(), chunk);
        }
    }
    return true;
}

bool findVdiParentPath(const std::string& childPath, const uint8_t* parentUuid, std::string& out,
                       std::string& err) {
    out.clear();
    std::error_code ec;
    const auto dir = utf8Path(childPath).parent_path();
    int seenEntries = 0;
    int seenVdis = 0;
    for (const auto& ent : std::filesystem::directory_iterator(dir, ec)) {
        if (ec) break;
        if (++seenEntries > 256) break;
        if (!ent.is_regular_file(ec)) continue;
        auto ext = pathToUtf8(ent.path().extension());
        for (char& c : ext) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (ext != ".vdi") continue;
        if (++seenVdis > 64) break;
        const std::string cand = pathToUtf8(ent.path());
        if (cand == childPath) continue;
        std::ifstream in(utf8Path(cand), std::ios::binary);
        if (!in) continue;
        uint8_t hdr[424]{};
        in.read(reinterpret_cast<char*>(hdr), sizeof(hdr));
        if (static_cast<size_t>(in.gcount()) < sizeof(hdr)) continue;
        if (readLe32(hdr + 64) != 0xBEDA107Fu) continue;
        if (std::memcmp(hdr + 392, parentUuid, 16) == 0) {
            out = cand;
            return true;
        }
    }
    err = "VDI parent image not found";
    return false;
}

bool extractVdiPayload(const uint8_t* image, size_t n, std::vector<uint8_t>& payload,
                       std::string& err, const std::string& imagePath,
                       std::vector<std::string>& visited) {
    payload.clear();
    if (!image || n < 400 || readLe32(image + 64) != 0xBEDA107Fu) {
        err = "not a VDI header";
        return false;
    }
    const uint32_t type = readLe32(image + 76);
    const uint32_t offBmap = readLe32(image + 340);
    const uint32_t offData = readLe32(image + 344);
    const uint32_t sectorSize = readLe32(image + 360);
    const uint64_t diskSize = readLe64(image + 368);
    const uint32_t blockSize = readLe32(image + 376);
    const uint32_t blocks = readLe32(image + 384);
    if (type == 4 || type == 3) {
        if (imagePath.empty()) {
            err = "VDI differencing / undo not supported";
            return false;
        }
        if (n < 424) {
            err = "VDI parent UUID missing";
            return false;
        }
        std::string parentPath;
        if (!findVdiParentPath(imagePath, image + 408, parentPath, err)) return false;
        if (isHttpUrl(parentPath) || parentPath == imagePath) {
            err = "VDI parent path invalid";
            return false;
        }
        if (!extractVhdFileDepth(parentPath, payload, err, visited)) return false;
    } else if (type != 1 && type != 2) {
        err = "unsupported VDI type";
        return false;
    }
    if (sectorSize != 512) {
        err = "VDI sector size must be 512";
        return false;
    }
    if (diskSize == 0 || (diskSize % 512) != 0 || diskSize > kVhdFamilyMaxExpandBytes) {
        err = "invalid VDI virtual size";
        return false;
    }
    if (blockSize < 512 || (blockSize & (blockSize - 1)) != 0 || blocks == 0 ||
        blocks > 65536) {
        err = "invalid VDI block map";
        return false;
    }
    const uint64_t bmapBytes = static_cast<uint64_t>(blocks) * 4;
    if (offBmap == 0 || static_cast<uint64_t>(offBmap) > n || bmapBytes > n - offBmap) {
        err = "VDI block map out of range";
        return false;
    }
    if (payload.empty()) payload.assign(static_cast<size_t>(diskSize), 0);
    if (payload.size() != diskSize) {
        err = "VDI parent virtual size mismatch";
        payload.clear();
        return false;
    }
    const uint8_t* bmap = image + offBmap;
    for (uint32_t i = 0; i < blocks; ++i) {
        const uint32_t idx = readLe32(bmap + static_cast<size_t>(i) * 4);
        if (idx == 0xFFFFFFFFu || idx == 0xFFFFFFFEu) continue;
        const uint64_t virtOff = static_cast<uint64_t>(i) * blockSize;
        if (virtOff >= diskSize) break;
        const uint64_t srcOff = static_cast<uint64_t>(offData) + static_cast<uint64_t>(idx) * blockSize;
        const size_t chunk = static_cast<size_t>(std::min<uint64_t>(blockSize, diskSize - virtOff));
        if (srcOff > n || chunk > n - srcOff) {
            err = "VDI data block out of range";
            payload.clear();
            return false;
        }
        std::memcpy(payload.data() + static_cast<size_t>(virtOff), image + static_cast<size_t>(srcOff),
                    chunk);
    }
    return true;
}

constexpr uint64_t kQcowOffMask = 0x00fffffffffffe00ULL;
constexpr uint64_t kQcowCompressed = 1ull << 62;

bool extractQcow2Payload(const uint8_t* image, size_t n, std::vector<uint8_t>& payload,
                         std::string& err, const std::string& imagePath,
                         std::vector<std::string>& visited) {
    payload.clear();
    if (!image || n < 72 || std::memcmp(image, "QFI\xfb", 4) != 0) {
        err = "not a QCOW2 header";
        return false;
    }
    const uint32_t version = readBe32(image + 4);
    if (version != 2 && version != 3) {
        err = "unsupported QCOW version";
        return false;
    }
    const uint64_t backOff = readBe64(image + 8);
    const uint32_t backLen = readBe32(image + 16);
    if (backOff != 0 || backLen != 0) {
        if (imagePath.empty()) {
            err = "QCOW2 backing file not supported";
            return false;
        }
        if (backOff == 0 || backLen == 0 || backLen > 255 || backOff > n ||
            backLen > n - backOff) {
            err = "QCOW2 backing file invalid";
            return false;
        }
        std::string hint(reinterpret_cast<const char*>(image + static_cast<size_t>(backOff)),
                         backLen);
        const auto z = hint.find('\0');
        if (z != std::string::npos) hint.resize(z);
        if (hint.empty() || hint == "." || hint == ".." ||
            hint.find('\\') != std::string::npos ||
            hint.find('/') != std::string::npos || hint.find(':') != std::string::npos) {
            err = "QCOW2 backing file name invalid";
            return false;
        }
        const std::string parentPath =
            pathToUtf8(utf8Path(imagePath).parent_path() / utf8Path(hint));
        if (parentPath.empty() || isHttpUrl(parentPath) || parentPath == imagePath) {
            err = "QCOW2 backing path invalid";
            return false;
        }
        if (!extractVhdFileDepth(parentPath, payload, err, visited)) return false;
    }
    const uint32_t clusterBits = readBe32(image + 20);
    const uint64_t virt = readBe64(image + 24);
    const uint32_t crypt = readBe32(image + 32);
    const uint32_t l1Size = readBe32(image + 36);
    const uint64_t l1Off = readBe64(image + 40);
    const uint32_t nSnap = readBe32(image + 60);
    if (crypt != 0) {
        err = "QCOW2 encryption not supported";
        return false;
    }
    if (nSnap != 0) {
        err = "QCOW2 snapshots not supported";
        return false;
    }
    if (clusterBits < 9 || clusterBits > 21) {
        err = "invalid QCOW2 cluster_bits";
        return false;
    }
    if (virt == 0 || (virt % 512) != 0 || virt > kVhdFamilyMaxExpandBytes) {
        err = "invalid QCOW2 virtual size";
        return false;
    }
    if (version >= 3 && n >= 80 && readBe64(image + 72) != 0) {
        err = "QCOW2 incompatible features not supported";
        return false;
    }
    const uint64_t cluster = 1ull << clusterBits;
    const uint64_t l2Entries = cluster / 8;
    const uint64_t l1Bytes = static_cast<uint64_t>(l1Size) * 8;
    if (l2Entries == 0 || l1Size == 0 || l1Size > 4096 || l1Off > n || l1Bytes > n - l1Off) {
        err = "invalid QCOW2 L1 table";
        return false;
    }
    if (payload.empty()) payload.assign(static_cast<size_t>(virt), 0);
    if (payload.size() != virt) {
        err = "QCOW2 backing virtual size mismatch";
        payload.clear();
        return false;
    }
    const uint64_t nClusters = (virt + cluster - 1) / cluster;
    for (uint64_t i = 0; i < nClusters; ++i) {
        const uint64_t l1Index = i / l2Entries;
        if (l1Index >= l1Size) break;
        const uint64_t l1e = readBe64(image + static_cast<size_t>(l1Off + l1Index * 8));
        if (l1e & kQcowCompressed) {
            err = "QCOW2 compressed cluster not supported";
            payload.clear();
            return false;
        }
        const uint64_t l2Off = l1e & kQcowOffMask;
        if (l2Off == 0) continue;
        if (l2Off > n || cluster > n - l2Off) {
            err = "QCOW2 L2 table out of range";
            payload.clear();
            return false;
        }
        const uint64_t l2Index = i % l2Entries;
        const uint64_t l2e = readBe64(image + static_cast<size_t>(l2Off + l2Index * 8));
        const uint64_t virtOff = i * cluster;
        const size_t chunk = static_cast<size_t>(std::min(cluster, virt - virtOff));
        if (l2e & kQcowCompressed) {
            const uint32_t cshift = 62u - (clusterBits - 8u);
            const uint64_t cmask = (1ull << (clusterBits - 8u)) - 1u;
            const uint64_t nb = ((l2e >> cshift) & cmask) + 1u;
            const uint64_t host = l2e & ((1ull << cshift) - 1u);
            // QEMU QCOW2 spec: compressed cluster length is nb*512 - (host & 511).
            const uint64_t nComp = nb * 512u - (host & 511u);
            if (host == 0 || nb == 0 || nComp == 0 || host > n || nComp > n - host) {
                err = "QCOW2 compressed cluster out of range";
                payload.clear();
                return false;
            }
            z_stream zs;
            std::memset(&zs, 0, sizeof(zs));
            if (inflateInit2(&zs, -15) != Z_OK) {
                err = "QCOW2 compressed cluster inflate init failed";
                payload.clear();
                return false;
            }
            std::vector<uint8_t> plain(static_cast<size_t>(cluster), 0);
            zs.next_in = const_cast<Bytef*>(image + static_cast<size_t>(host));
            zs.avail_in = static_cast<uInt>(nComp);
            zs.next_out = plain.data();
            zs.avail_out = static_cast<uInt>(plain.size());
            const int rc = inflate(&zs, Z_FINISH);
            const size_t produced = static_cast<size_t>(zs.total_out);
            inflateEnd(&zs);
            if (rc != Z_STREAM_END || produced < chunk) {
                err = "QCOW2 compressed cluster not supported";
                payload.clear();
                return false;
            }
            std::memcpy(payload.data() + static_cast<size_t>(virtOff), plain.data(), chunk);
            continue;
        }
        if (l2e & 1ull) {
            // QCOW2 v3 QCOW_OFLAG_ZERO explicitly masks backing-file data with zeros.
            std::memset(payload.data() + static_cast<size_t>(virtOff), 0, chunk);
            continue;
        }
        const uint64_t host = l2e & kQcowOffMask;
        if (host == 0) continue;
        if (host > n || chunk > n - host) {
            err = "QCOW2 data cluster out of range";
            payload.clear();
            return false;
        }
        std::memcpy(payload.data() + static_cast<size_t>(virtOff), image + static_cast<size_t>(host),
                    chunk);
    }
    return true;
}

} // namespace

std::vector<uint8_t> wrapFixedVhd(const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> out = payload;
    out.resize(payload.size() + kVhdFooter, 0);
    writeFooter(out.data() + payload.size(), payload.size(), kVhdTypeFixed, ~uint64_t{0});
    return out;
}

std::vector<uint8_t> wrapDynamicVhd(const std::vector<uint8_t>& payload,
                                    const std::string& parentRelative) {
    const uint64_t virtualSize = payload.size();
    const uint32_t entries = virtualSize == 0
        ? 0
        : static_cast<uint32_t>((virtualSize + kDynBlockSize - 1) / kDynBlockSize);
    const uint32_t batBytes = std::max(512u, ((entries * 4u + 511u) / 512u) * 512u);
    const uint32_t bitmapBytes = 512;
    const uint32_t blockOnDisk = bitmapBytes + kDynBlockSize;
    const uint32_t firstDataSector = static_cast<uint32_t>((kVhdFooter + kDynHeader + batBytes) / 512);

    std::vector<uint32_t> bat(entries, 0xFFFFFFFFu);
    std::vector<uint8_t> dataBlobs;
    uint32_t nextSector = firstDataSector;
    for (uint32_t i = 0; i < entries; ++i) {
        const size_t off = static_cast<size_t>(i) * kDynBlockSize;
        const size_t n = std::min(static_cast<size_t>(kDynBlockSize), payload.size() - off);
        bool used = false;
        for (size_t j = 0; j < n; ++j) {
            if (payload[off + j] != 0) {
                used = true;
                break;
            }
        }
        if (!used) continue;
        bat[i] = nextSector;
        std::vector<uint8_t> blk(blockOnDisk, 0);
        std::memset(blk.data(), 0xFF, 16);
        std::memcpy(blk.data() + bitmapBytes, payload.data() + off, n);
        dataBlobs.insert(dataBlobs.end(), blk.begin(), blk.end());
        nextSector += blockOnDisk / 512;
    }

    std::vector<uint8_t> out(kVhdFooter + kDynHeader + batBytes, 0);
    uint8_t* h = out.data() + kVhdFooter;
    std::memcpy(h, "cxsparse", 8);
    std::memset(h + 8, 0xFF, 8);
    writeBe64(h + 16, kVhdFooter + kDynHeader);
    writeBe32(h + 24, 0x00010000);
    writeBe32(h + 28, entries);
    writeBe32(h + 32, kDynBlockSize);
    if (!parentRelative.empty()) {
        for (size_t i = 0; i < parentRelative.size() && i < 255; ++i) {
            h[64 + i * 2] = static_cast<uint8_t>(parentRelative[i]);
        }
    }
    writeBe32(h + 36, onesComplementSum(h, kDynHeader, 36, 4));

    uint8_t* batp = out.data() + kVhdFooter + kDynHeader;
    for (uint32_t i = 0; i < entries; ++i) writeBe32(batp + i * 4, bat[i]);
    out.insert(out.end(), dataBlobs.begin(), dataBlobs.end());

    std::vector<uint8_t> footer(kVhdFooter, 0);
    writeFooter(footer.data(), virtualSize,
                parentRelative.empty() ? kVhdTypeDynamic : kVhdTypeDifferencing, kVhdFooter);
    std::memcpy(out.data(), footer.data(), kVhdFooter);
    out.insert(out.end(), footer.begin(), footer.end());
    return out;
}

std::vector<uint8_t> wrapVmdk(const std::vector<uint8_t>& payload, bool hasParent,
                              bool compressed, const std::string& parentRelative) {
    constexpr uint64_t kGrainSectors = 128;
    constexpr uint32_t kGtesPerGt = 512;
    constexpr uint64_t kDescSectors = 20;
    const uint64_t capacity = payload.size() / 512;
    const uint64_t numGrains = capacity == 0 ? 0 : (capacity + kGrainSectors - 1) / kGrainSectors;
    const uint64_t numGts = numGrains == 0 ? 1 : (numGrains + kGtesPerGt - 1) / kGtesPerGt;
    const uint64_t gdOff = 1 + kDescSectors;
    const uint64_t gtOff = gdOff + 1;
    const uint64_t grainOff = kGrainSectors; // 64 KiB aligned

    std::vector<uint32_t> gt(static_cast<size_t>(numGts * kGtesPerGt), 0);
    std::vector<uint8_t> grains;
    uint64_t nextGrain = grainOff;
    for (uint64_t i = 0; i < numGrains; ++i) {
        const size_t off = static_cast<size_t>(i * kGrainSectors * 512);
        const size_t n = std::min(static_cast<size_t>(kGrainSectors * 512), payload.size() - off);
        bool used = false;
        for (size_t j = 0; j < n; ++j) {
            if (payload[off + j] != 0) {
                used = true;
                break;
            }
        }
        if (!used) continue;
        std::vector<uint8_t> g(static_cast<size_t>(kGrainSectors * 512), 0);
        std::memcpy(g.data(), payload.data() + off, n);
        if (!compressed) {
            gt[static_cast<size_t>(i)] = static_cast<uint32_t>(nextGrain);
            grains.insert(grains.end(), g.begin(), g.end());
            nextGrain += kGrainSectors;
            continue;
        }
        uLong zlen = compressBound(static_cast<uLong>(g.size()));
        std::vector<uint8_t> z(static_cast<size_t>(zlen));
        if (compress(z.data(), &zlen, g.data(), static_cast<uLong>(g.size())) != Z_OK) continue;
        const size_t packed = 12 + static_cast<size_t>(zlen);
        const uint64_t sectors = (packed + 511) / 512;
        std::vector<uint8_t> blob(static_cast<size_t>(sectors * 512), 0);
        writeLe64(blob.data(), i * kGrainSectors);
        writeLe32(blob.data() + 8, static_cast<uint32_t>(zlen));
        std::memcpy(blob.data() + 12, z.data(), static_cast<size_t>(zlen));
        gt[static_cast<size_t>(i)] = static_cast<uint32_t>(nextGrain);
        grains.insert(grains.end(), blob.begin(), blob.end());
        nextGrain += sectors;
    }

    const size_t fileSectors = static_cast<size_t>(std::max(grainOff, nextGrain));
    std::vector<uint8_t> out(fileSectors * 512, 0);
    writeLe32(out.data(), 0x564d444b);
    writeLe32(out.data() + 4, 1);
    writeLe32(out.data() + 8, compressed ? (1u | (1u << 16)) : 1u);
    writeLe64(out.data() + 12, capacity);
    writeLe64(out.data() + 20, kGrainSectors);
    writeLe64(out.data() + 28, 1);
    writeLe64(out.data() + 36, kDescSectors);
    writeLe32(out.data() + 44, kGtesPerGt);
    writeLe64(out.data() + 56, gdOff);
    writeLe64(out.data() + 64, grainOff);
    out[73] = '\n';
    out[74] = ' ';
    out[75] = '\r';
    out[76] = '\n';
    if (compressed) writeLe16(out.data() + 77, 1);

    char desc[1024];
    if (!parentRelative.empty()) {
        std::snprintf(desc, sizeof(desc),
                      "# Disk DescriptorFile\n"
                      "version=1\n"
                      "CID=fffffffe\n"
                      "parentCID=%s\n"
                      "parentFileNameHint=\"%s\"\n"
                      "createType=\"monolithicSparse\"\n"
                      "RW %llu SPARSE \"byteback.vmdk\"\n",
                      hasParent ? "abcdef01" : "ffffffff",
                      parentRelative.c_str(),
                      static_cast<unsigned long long>(capacity));
    } else {
        std::snprintf(desc, sizeof(desc),
                      "# Disk DescriptorFile\n"
                      "version=1\n"
                      "CID=fffffffe\n"
                      "parentCID=%s\n"
                      "createType=\"monolithicSparse\"\n"
                      "RW %llu SPARSE \"byteback.vmdk\"\n",
                      hasParent ? "abcdef01" : "ffffffff",
                      static_cast<unsigned long long>(capacity));
    }
    std::memcpy(out.data() + 512, desc, std::strlen(desc));

    writeLe32(out.data() + static_cast<size_t>(gdOff * 512), static_cast<uint32_t>(gtOff));
    uint8_t* gtp = out.data() + static_cast<size_t>(gtOff * 512);
    for (size_t i = 0; i < gt.size(); ++i) writeLe32(gtp + i * 4, gt[i]);
    if (!grains.empty()) {
        std::memcpy(out.data() + static_cast<size_t>(grainOff * 512), grains.data(), grains.size());
    }
    return out;
}

std::vector<uint8_t> wrapVdi(const std::vector<uint8_t>& payload, bool differencing) {
    const uint32_t blockSize = static_cast<uint32_t>(k1MiB);
    const uint32_t blocks = payload.empty()
        ? 0
        : static_cast<uint32_t>((payload.size() + blockSize - 1) / blockSize);
    const uint32_t offBmap = 512;
    const uint32_t bmapBytes = std::max(512u, ((blocks * 4u + 511u) / 512u) * 512u);
    const uint32_t offData = offBmap + bmapBytes;

    std::vector<uint32_t> bmap(blocks, 0xFFFFFFFEu);
    std::vector<uint8_t> dataBlobs;
    uint32_t allocated = 0;
    for (uint32_t i = 0; i < blocks; ++i) {
        const size_t off = static_cast<size_t>(i) * blockSize;
        const size_t n = std::min(static_cast<size_t>(blockSize), payload.size() - off);
        bool used = false;
        for (size_t j = 0; j < n; ++j) {
            if (payload[off + j] != 0) {
                used = true;
                break;
            }
        }
        if (!used) continue;
        bmap[i] = allocated++;
        std::vector<uint8_t> blk(blockSize, 0);
        std::memcpy(blk.data(), payload.data() + off, n);
        dataBlobs.insert(dataBlobs.end(), blk.begin(), blk.end());
    }

    std::vector<uint8_t> out(static_cast<size_t>(offData) + dataBlobs.size(), 0);
    const char* info = "<<< Oracle VM VirtualBox Disk Image >>>\n";
    std::memcpy(out.data(), info, std::strlen(info));
    writeLe32(out.data() + 64, 0xBEDA107Fu);
    writeLe32(out.data() + 68, 0x00010001u);
    writeLe32(out.data() + 72, 400);
    writeLe32(out.data() + 76, differencing ? 4u : 1u);
    writeLe32(out.data() + 340, offBmap);
    writeLe32(out.data() + 344, offData);
    writeLe32(out.data() + 360, 512);
    writeLe64(out.data() + 368, payload.size());
    writeLe32(out.data() + 376, blockSize);
    writeLe32(out.data() + 384, blocks);
    writeLe32(out.data() + 388, allocated);
    std::memset(out.data() + 392, differencing ? 0xCE : 0xCD, 16);
    if (differencing) std::memset(out.data() + 408, 0xCD, 16);
    for (uint32_t i = 0; i < blocks; ++i) writeLe32(out.data() + offBmap + i * 4, bmap[i]);
    if (!dataBlobs.empty()) {
        std::memcpy(out.data() + offData, dataBlobs.data(), dataBlobs.size());
    }
    return out;
}

std::vector<uint8_t> wrapQcow2(const std::vector<uint8_t>& payload, bool hasBacking,
                               bool compressed, const std::string& backingRelative) {
    constexpr uint32_t kClusterBits = 16;
    constexpr uint32_t kCluster = 1u << kClusterBits;
    constexpr uint64_t kCopied = 1ull << 63;
    constexpr uint32_t kCsizeShift = 62 - (kClusterBits - 8);
    const uint64_t virt = payload.size();
    const uint32_t nClusters =
        virt == 0 ? 0 : static_cast<uint32_t>((virt + kCluster - 1) / kCluster);
    const uint64_t l1Off = kCluster;
    const uint64_t l2Off = 2ull * kCluster;
    const uint64_t dataOff = 3ull * kCluster;

    if (!compressed) {
        const bool namedBack = !backingRelative.empty();
        uint32_t used = 0;
        if (namedBack) {
            for (uint32_t i = 0; i < nClusters; ++i) {
                const size_t src = static_cast<size_t>(i) * kCluster;
                if (src >= payload.size()) break;
                const size_t n = std::min(payload.size() - src, static_cast<size_t>(kCluster));
                bool nz = false;
                for (size_t j = 0; j < n; ++j) {
                    if (payload[src + j] != 0) {
                        nz = true;
                        break;
                    }
                }
                if (nz) ++used;
            }
        } else {
            used = nClusters;
        }
        const uint64_t outSize = dataOff + static_cast<uint64_t>(used) * kCluster;
        std::vector<uint8_t> out(static_cast<size_t>(outSize), 0);
        out[0] = 'Q';
        out[1] = 'F';
        out[2] = 'I';
        out[3] = 0xFB;
        writeBe32(out.data() + 4, 2);
        if (namedBack) {
            writeBe64(out.data() + 8, 72);
            writeBe32(out.data() + 16, static_cast<uint32_t>(backingRelative.size()));
            std::memcpy(out.data() + 72, backingRelative.data(), backingRelative.size());
        } else if (hasBacking) {
            writeBe64(out.data() + 8, 1);
            writeBe32(out.data() + 16, 1);
        }
        writeBe32(out.data() + 20, kClusterBits);
        writeBe64(out.data() + 24, virt);
        writeBe32(out.data() + 36, 1);
        writeBe64(out.data() + 40, l1Off);
        writeBe64(out.data() + l1Off, l2Off | kCopied);
        uint32_t next = 0;
        for (uint32_t i = 0; i < nClusters; ++i) {
            const size_t src = static_cast<size_t>(i) * kCluster;
            if (src >= payload.size()) break;
            const size_t n = std::min(payload.size() - src, static_cast<size_t>(kCluster));
            if (namedBack) {
                bool nz = false;
                for (size_t j = 0; j < n; ++j) {
                    if (payload[src + j] != 0) {
                        nz = true;
                        break;
                    }
                }
                if (!nz) continue;
            }
            const uint64_t host = dataOff + static_cast<uint64_t>(next++) * kCluster;
            writeBe64(out.data() + l2Off + static_cast<size_t>(i) * 8, host | kCopied);
            std::memcpy(out.data() + static_cast<size_t>(host), payload.data() + src, n);
        }
        return out;
    }

    std::vector<std::vector<uint8_t>> blobs(nClusters);
    size_t packed = 0;
    for (uint32_t i = 0; i < nClusters; ++i) {
        const size_t src = static_cast<size_t>(i) * kCluster;
        if (src >= payload.size()) break;
        const size_t n = std::min(payload.size() - src, static_cast<size_t>(kCluster));
        std::vector<uint8_t> cluster(kCluster, 0);
        std::memcpy(cluster.data(), payload.data() + src, n);
        z_stream zs;
        std::memset(&zs, 0, sizeof(zs));
        if (deflateInit2(&zs, Z_DEFAULT_COMPRESSION, Z_DEFLATED, -12, 8, Z_DEFAULT_STRATEGY) != Z_OK)
            return {};
        std::vector<uint8_t> blob(compressBound(static_cast<uLong>(kCluster)));
        zs.next_in = cluster.data();
        zs.avail_in = static_cast<uInt>(kCluster);
        zs.next_out = blob.data();
        zs.avail_out = static_cast<uInt>(blob.size());
        const int rc = deflate(&zs, Z_FINISH);
        const size_t produced = blob.size() - zs.avail_out;
        deflateEnd(&zs);
        if (rc != Z_STREAM_END || produced == 0) return {};
        blob.resize(produced);
        const uint32_t nb = static_cast<uint32_t>((produced + 511) / 512);
        if (nb == 0 || nb > 256) return {};
        blob.resize(static_cast<size_t>(nb) * 512, 0);
        packed += blob.size();
        blobs[i] = std::move(blob);
    }
    std::vector<uint8_t> out(static_cast<size_t>(dataOff + packed), 0);
    out[0] = 'Q';
    out[1] = 'F';
    out[2] = 'I';
    out[3] = 0xFB;
    writeBe32(out.data() + 4, 2);
    if (hasBacking) {
        writeBe64(out.data() + 8, 1);
        writeBe32(out.data() + 16, 1);
    }
    writeBe32(out.data() + 20, kClusterBits);
    writeBe64(out.data() + 24, virt);
    writeBe32(out.data() + 36, 1);
    writeBe64(out.data() + 40, l1Off);
    writeBe64(out.data() + l1Off, l2Off | kCopied);
    uint64_t host = dataOff;
    for (uint32_t i = 0; i < nClusters; ++i) {
        if (blobs[i].empty()) continue;
        const uint32_t nb = static_cast<uint32_t>(blobs[i].size() / 512);
        const uint64_t desc = host | (static_cast<uint64_t>(nb - 1) << kCsizeShift) | (1ull << 62);
        writeBe64(out.data() + l2Off + static_cast<size_t>(i) * 8, desc);
        std::memcpy(out.data() + static_cast<size_t>(host), blobs[i].data(), blobs[i].size());
        host += blobs[i].size();
    }
    return out;
}

constexpr uint32_t kDmgKoly = 512;
constexpr uint32_t kDmgMishHdr = 204;
constexpr uint32_t kDmgRun = 40;
constexpr uint32_t kDmgRaw = 1;
constexpr uint32_t kDmgZero = 2;
constexpr uint32_t kDmgAdc = 0x80000004u;
constexpr uint32_t kDmgZlib = 0x80000005u;
constexpr uint32_t kDmgBzip2 = 0x80000006u;
constexpr uint32_t kDmgTerm = 0xFFFFFFFFu;

std::string dmgB64Enc(const uint8_t* p, size_t n) {
    static const char kTab[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string o;
    o.reserve(((n + 2) / 3) * 4);
    for (size_t i = 0; i < n; i += 3) {
        const uint32_t v = (static_cast<uint32_t>(p[i]) << 16) |
                           (i + 1 < n ? static_cast<uint32_t>(p[i + 1]) << 8 : 0) |
                           (i + 2 < n ? static_cast<uint32_t>(p[i + 2]) : 0);
        o.push_back(kTab[(v >> 18) & 63]);
        o.push_back(kTab[(v >> 12) & 63]);
        o.push_back(i + 1 < n ? kTab[(v >> 6) & 63] : '=');
        o.push_back(i + 2 < n ? kTab[v & 63] : '=');
    }
    return o;
}

int dmgB64Val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

bool dmgB64Dec(const std::string& s, std::vector<uint8_t>& out) {
    std::string t;
    t.reserve(s.size());
    for (char c : s) {
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t') continue;
        t.push_back(c);
    }
    if (t.empty() || (t.size() % 4) != 0) return false;
    out.clear();
    out.reserve((t.size() / 4) * 3);
    for (size_t i = 0; i < t.size(); i += 4) {
        const int a = dmgB64Val(t[i]);
        const int b = dmgB64Val(t[i + 1]);
        if (a < 0 || b < 0) return false;
        out.push_back(static_cast<uint8_t>((a << 2) | (b >> 4)));
        if (t[i + 2] != '=') {
            const int c = dmgB64Val(t[i + 2]);
            if (c < 0) return false;
            out.push_back(static_cast<uint8_t>(((b & 15) << 4) | (c >> 2)));
            if (t[i + 3] != '=') {
                const int d = dmgB64Val(t[i + 3]);
                if (d < 0) return false;
                out.push_back(static_cast<uint8_t>(((c & 3) << 6) | d));
            }
        }
    }
    return true;
}

bool dmgZlibDeflate(const uint8_t* in, size_t inLen, std::vector<uint8_t>& out) {
    z_stream zs;
    std::memset(&zs, 0, sizeof(zs));
    if (deflateInit(&zs, Z_DEFAULT_COMPRESSION) != Z_OK) return false;
    const uLong bound = compressBound(static_cast<uLong>(inLen));
    out.resize(bound);
    zs.next_in = const_cast<Bytef*>(in);
    zs.avail_in = static_cast<uInt>(inLen);
    zs.next_out = out.data();
    zs.avail_out = static_cast<uInt>(out.size());
    const int rc = deflate(&zs, Z_FINISH);
    const size_t n = out.size() - zs.avail_out;
    deflateEnd(&zs);
    if (rc != Z_STREAM_END) return false;
    out.resize(n);
    return true;
}

bool dmgBzip2Decompress(const uint8_t* in, size_t inLen, uint8_t* out, size_t outCap,
                        size_t* produced) {
    bz_stream zs;
    std::memset(&zs, 0, sizeof(zs));
    if (BZ2_bzDecompressInit(&zs, 0, 0) != BZ_OK) return false;
    zs.next_in = const_cast<char*>(reinterpret_cast<const char*>(in));
    zs.avail_in = static_cast<unsigned int>(inLen);
    zs.next_out = reinterpret_cast<char*>(out);
    zs.avail_out = static_cast<unsigned int>(outCap);
    const int rc = BZ2_bzDecompress(&zs);
    if (produced) *produced = static_cast<size_t>(zs.total_out_lo32);
    BZ2_bzDecompressEnd(&zs);
    return rc == BZ_STREAM_END;
}

bool dmgZlibInflate(const uint8_t* in, size_t inLen, uint8_t* out, size_t outCap, size_t* produced) {
    z_stream zs;
    std::memset(&zs, 0, sizeof(zs));
    if (inflateInit(&zs) != Z_OK) return false;
    zs.next_in = const_cast<Bytef*>(in);
    zs.avail_in = static_cast<uInt>(inLen);
    zs.next_out = out;
    zs.avail_out = static_cast<uInt>(outCap);
    const int rc = inflate(&zs, Z_FINISH);
    *produced = zs.total_out;
    inflateEnd(&zs);
    return rc == Z_STREAM_END;
}

void adcCompress(const uint8_t* in, size_t inLen, std::vector<uint8_t>& out) {
    out.clear();
    size_t i = 0;
    while (i < inLen) {
        if (i >= 1) {
            size_t run = 0;
            while (i + run < inLen && in[i + run] == in[i - 1] && run < 34) ++run;
            if (run >= 3) {
                out.push_back(static_cast<uint8_t>(0x80 | ((run - 3) << 2)));
                out.push_back(0);
                i += run;
                continue;
            }
        }
        size_t n = std::min(size_t{64}, inLen - i);
        size_t lit = 1;
        while (lit < n) {
            if (lit >= 3 && in[i + lit] == in[i + lit - 1] &&
                in[i + lit - 1] == in[i + lit - 2]) {
                lit -= 2;
                break;
            }
            ++lit;
        }
        out.push_back(static_cast<uint8_t>(lit - 1));
        out.insert(out.end(), in + i, in + i + lit);
        i += lit;
    }
}

bool adcDecompress(const uint8_t* src, size_t srcLen, uint8_t* dst, size_t dstCap, size_t* produced) {
    *produced = 0;
    if (!src || !dst) return false;
    size_t i = 0, o = 0;
    while (i < srcLen) {
        const uint8_t c = src[i++];
        size_t len = 0, off = 0;
        if (c & 0x80) {
            if (i >= srcLen) return false;
            len = static_cast<size_t>(((c >> 2) & 0x1F) + 3);
            off = static_cast<size_t>(((c & 3) << 8) | src[i]) + 1;
            ++i;
        } else if (c & 0x40) {
            if (i + 1 >= srcLen) return false;
            len = static_cast<size_t>((c & 0x3F) + 4);
            off = (static_cast<size_t>(src[i]) << 8) + src[i + 1] + 1;
            i += 2;
        } else {
            len = static_cast<size_t>(c) + 1;
            if (i + len > srcLen || o + len > dstCap) return false;
            std::memcpy(dst + o, src + i, len);
            i += len;
            o += len;
            continue;
        }
        if (off == 0 || off > o || o + len > dstCap) return false;
        for (size_t k = 0; k < len; ++k) {
            dst[o] = dst[o - off];
            ++o;
        }
    }
    *produced = o;
    return o > 0;
}

bool extractDmgPayload(const uint8_t* image, size_t n, std::vector<uint8_t>& payload, std::string& err) {
    payload.clear();
    if (!image || n < kDmgKoly) {
        err = "DMG too small for koly footer";
        return false;
    }
    const uint8_t* k = image + (n - kDmgKoly);
    if (std::memcmp(k, "koly", 4) != 0) {
        err = "not a UDIF koly footer";
        return false;
    }
    if (readBe32(k + 4) != 4 || readBe32(k + 8) != kDmgKoly) {
        err = "unsupported UDIF koly version";
        return false;
    }
    const uint64_t dataOff = readBe64(k + 24);
    const uint64_t dataLen = readBe64(k + 32);
    const uint64_t xmlOff = readBe64(k + 216);
    const uint64_t xmlLen = readBe64(k + 224);
    const uint64_t sectors = readBe64(k + 492);
    if (sectors == 0 || sectors > (kVhdFamilyMaxExpandBytes / 512)) {
        err = "UDIF sector count exceeds 64 MiB cap";
        return false;
    }
    if (dataOff > n - kDmgKoly || dataLen > n - kDmgKoly - dataOff) {
        err = "UDIF data fork out of range";
        return false;
    }
    if (xmlOff > n - kDmgKoly || xmlLen == 0 || xmlLen > n - kDmgKoly - xmlOff) {
        err = "UDIF XML out of range";
        return false;
    }
    const std::string xml(reinterpret_cast<const char*>(image + xmlOff), static_cast<size_t>(xmlLen));
    if (xml.find("CEncryptedEncoding") != std::string::npos ||
        xml.find("encrypted-encoding") != std::string::npos) {
        err = "encrypted UDIF not supported";
        return false;
    }
    const auto blkx = xml.find("<key>blkx</key>");
    if (blkx == std::string::npos) {
        err = "UDIF XML missing blkx";
        return false;
    }
    const auto arrayEnd = xml.find("</array>", blkx);
    if (arrayEnd == std::string::npos) {
        err = "UDIF XML missing blkx array";
        return false;
    }
    payload.assign(static_cast<size_t>(sectors * 512), 0);
    size_t search = blkx;
    bool any = false;
    while (search < arrayEnd) {
        const auto ds = xml.find("<data>", search);
        if (ds == std::string::npos || ds >= arrayEnd) break;
        const auto de = xml.find("</data>", ds);
        if (de == std::string::npos || de >= arrayEnd) {
            err = "UDIF XML truncated data";
            payload.clear();
            return false;
        }
        search = de + 7;
        std::vector<uint8_t> mish;
        if (!dmgB64Dec(xml.substr(ds + 6, de - (ds + 6)), mish) || mish.size() < kDmgMishHdr + kDmgRun) {
            err = "UDIF mish decode failed";
            payload.clear();
            return false;
        }
        if (std::memcmp(mish.data(), "mish", 4) != 0) continue;
        const uint32_t nRuns = readBe32(mish.data() + 200);
        if (nRuns == 0 || nRuns > 4096) {
            err = "UDIF mish run count invalid";
            payload.clear();
            return false;
        }
        const uint64_t chunkStart = readBe64(mish.data() + 8);
        if (kDmgMishHdr + static_cast<uint64_t>(nRuns) * kDmgRun > mish.size()) {
            err = "UDIF mish truncated";
            payload.clear();
            return false;
        }
        for (uint32_t i = 0; i < nRuns; ++i) {
            const uint8_t* run = mish.data() + kDmgMishHdr + i * kDmgRun;
            const uint32_t type = readBe32(run);
            if (type == kDmgTerm) break;
            const uint64_t sec0 = readBe64(run + 8);
            const uint64_t nsec = readBe64(run + 16);
            const uint64_t cOff = readBe64(run + 24);
            const uint64_t cLen = readBe64(run + 32);
            if (nsec == 0) continue;
            if (nsec > sectors || chunkStart > sectors || sec0 > sectors - chunkStart) {
                err = "UDIF run sector out of range";
                payload.clear();
                return false;
            }
            const uint64_t destOff = (chunkStart + sec0) * 512;
            const uint64_t destLen = nsec * 512;
            if (destOff + destLen > payload.size()) {
                err = "UDIF run exceeds volume";
                payload.clear();
                return false;
            }
            // Standard UDIF zero-fill (0x00000000), sparse-zero (kDmgZero=2), and comment (0x7FFFFFFE).
            if (type == 0u || type == kDmgZero || type == 0x7FFFFFFEu) continue;
            if (type != kDmgRaw && type != kDmgZlib && type != kDmgAdc && type != kDmgBzip2) {
                err = "UDIF compression not supported";
                payload.clear();
                return false;
            }
            const uint64_t mishDataOff = readBe64(mish.data() + 24);
            if (mishDataOff > dataLen || cOff > dataLen - mishDataOff || cLen > dataLen - mishDataOff - cOff) {
                err = "UDIF run data fork out of range";
                payload.clear();
                return false;
            }
            const uint8_t* src = image + dataOff + mishDataOff + cOff;
            if (type == kDmgRaw) {
                const size_t ncopy = static_cast<size_t>(std::min(cLen, destLen));
                std::memcpy(payload.data() + static_cast<size_t>(destOff), src, ncopy);
            } else if (type == kDmgAdc) {
                size_t produced = 0;
                if (!adcDecompress(src, static_cast<size_t>(cLen), payload.data() + static_cast<size_t>(destOff),
                                   static_cast<size_t>(destLen), &produced) ||
                    produced == 0) {
                    err = "UDIF ADC decompress failed";
                    payload.clear();
                    return false;
                }
            } else if (type == kDmgBzip2) {
                size_t produced = 0;
                if (!dmgBzip2Decompress(src, static_cast<size_t>(cLen), payload.data() + static_cast<size_t>(destOff),
                                        static_cast<size_t>(destLen), &produced) ||
                    produced == 0) {
                    err = "UDIF bzip2 decompress failed";
                    payload.clear();
                    return false;
                }
            } else {
                size_t produced = 0;
                if (!dmgZlibInflate(src, static_cast<size_t>(cLen), payload.data() + static_cast<size_t>(destOff),
                                    static_cast<size_t>(destLen), &produced) ||
                    produced == 0) {
                    err = "UDIF zlib inflate failed";
                    payload.clear();
                    return false;
                }
            }
            any = true;
        }
    }
    if (!any) {
        err = "UDIF had no usable blkx runs";
        payload.clear();
        return false;
    }
    return true;
}

std::vector<uint8_t> wrapDmg(const std::vector<uint8_t>& payload, uint32_t blockType, bool encrypted) {
    const uint64_t sectors = payload.empty() ? 0 : (payload.size() + 511) / 512;
    std::vector<uint8_t> data;
    if (blockType == kDmgZlib) {
        if (!dmgZlibDeflate(payload.data(), payload.size(), data)) return {};
    } else if (blockType == kDmgAdc) {
        adcCompress(payload.data(), payload.size(), data);
    } else {
        data = payload;
    }
    std::vector<uint8_t> mish(kDmgMishHdr + 2 * kDmgRun, 0);
    std::memcpy(mish.data(), "mish", 4);
    writeBe32(mish.data() + 4, 1);
    writeBe64(mish.data() + 16, sectors);
    writeBe32(mish.data() + 200, 2);
    writeBe32(mish.data() + kDmgMishHdr, blockType);
    writeBe64(mish.data() + kDmgMishHdr + 16, sectors);
    writeBe64(mish.data() + kDmgMishHdr + 32, data.size());
    writeBe32(mish.data() + kDmgMishHdr + kDmgRun, kDmgTerm);
    std::string b64 = dmgB64Enc(mish.data(), mish.size());
    std::string xml =
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<plist version=\"1.0\"><dict><key>resource-fork</key><dict>";
    if (encrypted) xml += "<key>encrypted-encoding</key><dict><key>EncodingName</key>"
                          "<string>CEncryptedEncoding</string></dict>";
    xml += "<key>blkx</key><array><dict><key>Data</key><data>";
    xml += b64;
    xml += "</data></dict></array></dict></dict></plist>\n";
    std::vector<uint8_t> out(data.size() + xml.size() + kDmgKoly, 0);
    if (!data.empty()) std::memcpy(out.data(), data.data(), data.size());
    std::memcpy(out.data() + data.size(), xml.data(), xml.size());
    uint8_t* koly = out.data() + data.size() + xml.size();
    std::memcpy(koly, "koly", 4);
    writeBe32(koly + 4, 4);
    writeBe32(koly + 8, kDmgKoly);
    writeBe64(koly + 32, data.size());
    writeBe32(koly + 56, 1);
    writeBe32(koly + 60, 1);
    writeBe64(koly + 216, data.size());
    writeBe64(koly + 224, xml.size());
    writeBe32(koly + 488, 1);
    writeBe64(koly + 492, sectors);
    return out;
}

bool extractVhdPayloadDepth(const uint8_t* image, size_t n, std::vector<uint8_t>& payload,
                            std::string& err, const std::string& imagePath,
                            std::vector<std::string>& visited) {
    if (image && n >= 4 && std::memcmp(image, "QFI\xfb", 4) == 0) {
        return extractQcow2Payload(image, n, payload, err, imagePath, visited);
    }
    if (image && n >= kDmgKoly && std::memcmp(image + (n - kDmgKoly), "koly", 4) == 0) {
        return extractDmgPayload(image, n, payload, err);
    }
    if (image && n >= 8 && std::memcmp(image, "vhdxfile", 8) == 0) {
        return extractVhdxPayload(image, n, payload, err, imagePath, visited);
    }
    if (image && n >= 4 && std::memcmp(image, "KDMV", 4) == 0) {
        return extractVmdkPayload(image, n, payload, err, imagePath, visited);
    }
    if (image && n >= 68 && readLe32(image + 64) == 0xBEDA107Fu) {
        return extractVdiPayload(image, n, payload, err, imagePath, visited);
    }
    payload.clear();
    if (!image || n < kVhdFooter) {
        err = "VHD too small for footer";
        return false;
    }
    const uint8_t* f = image + (n - kVhdFooter);
    if (std::memcmp(f, "conectix", 8) != 0) {
        err = "not a Connectix VHD footer";
        return false;
    }
    if (readBe32(f + 0x40) != onesComplementSum(f, kVhdFooter, 0x40, 4)) {
        err = "VHD footer checksum mismatch";
        return false;
    }
    const uint32_t diskType = readBe32(f + 0x3C);
    const uint64_t virtualSize = readBe64(f + 0x30);
    if (virtualSize == 0 || (virtualSize % 512) != 0) {
        err = "invalid VHD virtual size";
        return false;
    }
    if (diskType == kVhdTypeDifferencing && imagePath.empty()) {
        err = "unsupported VHD type";
        return false;
    }
    if (diskType == kVhdTypeFixed) {
        if (virtualSize > n - kVhdFooter) {
            err = "invalid VHD virtual size";
            return false;
        }
        payload.assign(image, image + static_cast<size_t>(virtualSize));
        return true;
    }
    if (diskType != kVhdTypeDynamic && diskType != kVhdTypeDifferencing) {
        err = "unsupported VHD type";
        return false;
    }
    // ponytail: expand BAT into RAM; sparse ByteSource if virtual disks grow past 64 MiB.
    if (virtualSize > kVhdFamilyMaxExpandBytes) {
        err = "dynamic VHD virtual size exceeds 64 MiB cap";
        return false;
    }
    const uint64_t dataOffset = readBe64(f + 0x10);
    if (n < kDynHeader || dataOffset > n - kDynHeader) {
        err = "dynamic VHD header out of range";
        return false;
    }
    const uint8_t* h = image + static_cast<size_t>(dataOffset);
    if (std::memcmp(h, "cxsparse", 8) != 0) {
        err = "not a dynamic VHD header";
        return false;
    }
    if (readBe32(h + 36) != onesComplementSum(h, kDynHeader, 36, 4)) {
        err = "dynamic VHD header checksum mismatch";
        return false;
    }
    if (diskType == kVhdTypeDifferencing) {
        std::string hint;
        // Real Microsoft VHD Dynamic Header +64 stores Parent Unicode Name in UTF-16BE
        // (0x00, ch); also accept UTF-16LE (ch, 0x00) for legacy fixtures.
        const bool isBe = (h[64] == 0 && h[65] != 0);
        for (size_t i = 0; i < 255; ++i) {
            const uint8_t b0 = h[64 + i * 2];
            const uint8_t b1 = h[64 + i * 2 + 1];
            if (b0 == 0 && b1 == 0) break;
            const uint8_t hi = isBe ? b0 : b1;
            const uint8_t lo = isBe ? b1 : b0;
            if (hi != 0) {
                err = "VHD parent name invalid";
                return false;
            }
            hint.push_back(static_cast<char>(lo));
        }
        if (hint.empty() || hint == "." || hint == ".." ||
            hint.find('\\') != std::string::npos ||
            hint.find('/') != std::string::npos || hint.find(':') != std::string::npos) {
            err = "VHD parent name invalid";
            return false;
        }
        const std::string parentPath =
            pathToUtf8(utf8Path(imagePath).parent_path() / utf8Path(hint));
        if (parentPath.empty() || isHttpUrl(parentPath) || parentPath == imagePath) {
            err = "VHD parent path invalid";
            return false;
        }
        if (!extractVhdFileDepth(parentPath, payload, err, visited)) return false;
    }
    const uint64_t tableOffset = readBe64(h + 16);
    const uint32_t entries = readBe32(h + 28);
    const uint32_t blockSize = readBe32(h + 32);
    if (blockSize < 512 || blockSize > (2u << 20) || (blockSize & (blockSize - 1)) != 0) {
        err = "invalid dynamic VHD block size";
        return false;
    }
    if (entries == 0 || entries > 65536) {
        err = "invalid dynamic VHD BAT size";
        return false;
    }
    const uint64_t batBytes = static_cast<uint64_t>(entries) * 4;
    if (tableOffset > n || batBytes > n - tableOffset) {
        err = "dynamic VHD BAT out of range";
        return false;
    }
    uint32_t bitmapBytes = ((blockSize / 512) + 7) / 8;
    bitmapBytes = (bitmapBytes + 511) / 512 * 512;
    if (payload.empty()) payload.assign(static_cast<size_t>(virtualSize), 0);
    if (payload.size() != virtualSize) {
        err = "VHD parent virtual size mismatch";
        payload.clear();
        return false;
    }
    const uint8_t* bat = image + static_cast<size_t>(tableOffset);
    for (uint32_t i = 0; i < entries; ++i) {
        const uint32_t sector = readBe32(bat + i * 4);
        if (sector == 0xFFFFFFFFu) continue;
        const uint64_t virtOff = static_cast<uint64_t>(i) * blockSize;
        if (virtOff >= virtualSize) break;
        const size_t chunk = static_cast<size_t>(std::min<uint64_t>(blockSize, virtualSize - virtOff));
        const uint64_t bmOff = static_cast<uint64_t>(sector) * 512;
        const uint64_t dataOff = bmOff + bitmapBytes;
        if (dataOff > n || chunk > n - dataOff) {
            err = "dynamic VHD block out of range";
            payload.clear();
            return false;
        }
        const uint8_t* bm = image + static_cast<size_t>(bmOff);
        bool anyBitSet = false;
        const size_t nSec = (chunk + 511) / 512;
        for (size_t s = 0; s < (nSec + 7) / 8 && s < bitmapBytes; ++s) {
            if (bm[s] != 0) { anyBitSet = true; break; }
        }
        if (anyBitSet || diskType == kVhdTypeDifferencing) {
            for (size_t s = 0; s < nSec; ++s) {
                const bool present = (s / 8 < bitmapBytes) &&
                                     ((bm[s / 8] & (0x80u >> (s % 8))) != 0);
                const size_t secOff = s * 512;
                const size_t copyLen = std::min<size_t>(512, chunk - secOff);
                if (present) {
                    std::memcpy(payload.data() + static_cast<size_t>(virtOff) + secOff,
                                image + static_cast<size_t>(dataOff) + secOff, copyLen);
                } else if (diskType != kVhdTypeDifferencing) {
                    std::memset(payload.data() + static_cast<size_t>(virtOff) + secOff, 0, copyLen);
                }
            }
        } else {
            std::memcpy(payload.data() + static_cast<size_t>(virtOff), image + static_cast<size_t>(dataOff),
                        chunk);
        }
    }
    return true;
}

bool extractVhdPayload(const uint8_t* image, size_t n, std::vector<uint8_t>& payload,
                       std::string& err, const std::string& imagePath) {
    std::vector<std::string> visited;
    if (!imagePath.empty()) {
        std::error_code ec;
        auto canon = std::filesystem::weakly_canonical(utf8Path(imagePath), ec);
        visited.push_back(ec ? imagePath : pathToUtf8(canon));
    }
    return extractVhdPayloadDepth(image, n, payload, err, imagePath, visited);
}

bool extractVhdFileDepth(const std::string& path, std::vector<uint8_t>& payload, std::string& err,
                         std::vector<std::string>& visited) {
    payload.clear();
    if (visited.size() >= kMaxVirtualDiskChainDepth) {
        err = "virtual disk parent chain exceeds maximum depth";
        return false;
    }
    std::error_code ec;
    auto canon = std::filesystem::weakly_canonical(utf8Path(path), ec);
    const std::string key = ec ? path : pathToUtf8(canon);
    for (const auto& seen : visited) {
        if (seen == key) {
            err = "virtual disk parent cycle detected";
            return false;
        }
    }
    visited.push_back(key);

    std::ifstream in(utf8Path(path), std::ios::binary | std::ios::ate);
    if (!in) {
        err = "could not open VHD/VHDX/VMDK/VDI/QCOW2 file";
        return false;
    }
    const std::streamoff sz = in.tellg();
    if (sz <= 0 || sz > static_cast<std::streamoff>(64ull << 20)) {
        err = "virtual disk file exceeds 64 MiB cap";
        return false;
    }
    const size_t n = static_cast<size_t>(sz);
    in.seekg(0);
    std::vector<uint8_t> image(n);
    in.read(reinterpret_cast<char*>(image.data()), static_cast<std::streamsize>(n));
    if (static_cast<size_t>(in.gcount()) != n) {
        err = "could not read virtual disk file";
        return false;
    }
    return extractVhdPayloadDepth(image.data(), image.size(), payload, err, path, visited);
}

bool extractVhdFile(const std::string& path, std::vector<uint8_t>& payload, std::string& err) {
    std::vector<std::string> visited;
    return extractVhdFileDepth(path, payload, err, visited);
}

#include "vdisk_streaming.inc"

namespace {

class FixedVhdByteSource final : public ByteSource {
public:
    FixedVhdByteSource(std::unique_ptr<ByteSource> backing, uint64_t virtualSize)
        : backing_(std::move(backing)), virtualSize_(virtualSize) {}

    bool read(uint64_t offset, uint8_t* buf, size_t len) override {
        if (len == 0) return true;
        if (!buf || offset > virtualSize_ || len > virtualSize_ - offset) {
            lastErr_ = "fixed VHD read out of range";
            return false;
        }
        if (!backing_->read(offset, buf, len)) {
            lastErr_ = backing_->lastError();
            return false;
        }
        return true;
    }

    uint64_t size() const override { return virtualSize_; }
    std::string lastError() const override { return lastErr_; }

private:
    std::unique_ptr<ByteSource> backing_;
    uint64_t virtualSize_ = 0;
    std::string lastErr_;
};

class DynamicVhdByteSource final : public ByteSource {
public:
    DynamicVhdByteSource(std::unique_ptr<ByteSource> backing, uint64_t virtualSize,
                         uint32_t blockSize, uint32_t bitmapBytes, std::vector<uint32_t> bat,
                         std::unique_ptr<ByteSource> parent = nullptr)
        : backing_(std::move(backing)),
          virtualSize_(virtualSize),
          blockSize_(blockSize),
          bitmapBytes_(bitmapBytes),
          bat_(std::move(bat)),
          parent_(std::move(parent)) {}

    bool read(uint64_t offset, uint8_t* buf, size_t len) override {
        if (len == 0) return true;
        if (!buf || offset > virtualSize_ || len > virtualSize_ - offset) {
            lastErr_ = "dynamic VHD read out of range";
            return false;
        }
        size_t done = 0;
        while (done < len) {
            const uint64_t pos = offset + done;
            const uint64_t blkIdx = pos / blockSize_;
            const uint64_t inBlk = pos % blockSize_;
            const size_t chunk = static_cast<size_t>(
                std::min<uint64_t>(len - done, blockSize_ - inBlk));
            if (blkIdx >= bat_.size() || bat_[static_cast<size_t>(blkIdx)] == 0xFFFFFFFFu) {
                if (parent_) {
                    if (!parent_->read(pos, buf + done, chunk)) {
                        lastErr_ = parent_->lastError();
                        return false;
                    }
                } else {
                    std::memset(buf + done, 0, chunk);
                }
            } else {
                const uint64_t blkBase = static_cast<uint64_t>(bat_[static_cast<size_t>(blkIdx)]) * 512ull;
                if (bitmapBytes_ > 0) {
                    if (!haveBitmap_ || cachedBitmapBlk_ != blkIdx) {
                        bitmap_.assign(bitmapBytes_, 0);
                        if (!backing_->read(blkBase, bitmap_.data(), bitmapBytes_)) {
                            haveBitmap_ = false;
                            lastErr_ = backing_->lastError();
                            return false;
                        }
                        cachedBitmapBlk_ = blkIdx;
                        haveBitmap_ = true;
                    }
                    // MS VHD spec: MSB-first sector bitmap; bit 1 = present in child,
                    // bit 0 = absent (fall back to parent for differencing, else zero).
                    size_t sub = 0;
                    while (sub < chunk) {
                        const uint64_t blkByte = inBlk + sub;
                        const uint64_t sec = blkByte / 512ull;
                        const size_t inSec = static_cast<size_t>(blkByte % 512ull);
                        const bool present = sectorPresent(sec);
                        size_t run = std::min<size_t>(chunk - sub, 512u - inSec);
                        while (sub + run < chunk) {
                            const uint64_t nextSec = (inBlk + sub + run) / 512ull;
                            if (sectorPresent(nextSec) != present) break;
                            run += std::min<size_t>(chunk - (sub + run), 512u);
                        }
                        if (present) {
                            if (!backing_->read(blkBase + bitmapBytes_ + blkByte, buf + done + sub, run)) {
                                lastErr_ = backing_->lastError();
                                return false;
                            }
                        } else if (parent_) {
                            if (!parent_->read(pos + sub, buf + done + sub, run)) {
                                lastErr_ = parent_->lastError();
                                return false;
                            }
                        } else {
                            std::memset(buf + done + sub, 0, run);
                        }
                        sub += run;
                    }
                } else {
                    const uint64_t dataOff = blkBase + inBlk;
                    if (!backing_->read(dataOff, buf + done, chunk)) {
                        lastErr_ = backing_->lastError();
                        return false;
                    }
                }
            }
            done += chunk;
        }
        return true;
    }

    uint64_t size() const override { return virtualSize_; }
    std::string lastError() const override { return lastErr_; }

private:
    bool sectorPresent(uint64_t sec) const {
        const size_t bmByte = static_cast<size_t>(sec / 8ull);
        return bmByte < bitmap_.size() &&
               ((bitmap_[bmByte] & static_cast<uint8_t>(0x80u >> (sec % 8ull))) != 0);
    }

    std::unique_ptr<ByteSource> backing_;
    uint64_t virtualSize_ = 0;
    uint32_t blockSize_ = 0;
    uint32_t bitmapBytes_ = 0;
    std::vector<uint32_t> bat_;
    std::unique_ptr<ByteSource> parent_;
    std::vector<uint8_t> bitmap_;
    uint64_t cachedBitmapBlk_ = 0;
    bool haveBitmap_ = false;
    std::string lastErr_;
};

struct VhdVisitGuard {
    std::vector<std::string>& visited;
    VhdVisitGuard(std::vector<std::string>& v, std::string key) : visited(v) {
        visited.push_back(std::move(key));
    }
    ~VhdVisitGuard() {
        if (!visited.empty()) visited.pop_back();
    }
};

#include "vdisk_open.inc"

bool extractVhdParentHint(const uint8_t* dyn, ByteSource& backing, uint64_t fileSize,
                          std::string& hint, std::string& err) {
    hint.clear();
    // Real Microsoft VHD Dynamic Header +64 stores Parent Unicode Name in UTF-16BE
    // (0x00, ch); also accept UTF-16LE (ch, 0x00) for legacy fixtures.
    const bool isBe = (dyn[64] == 0 && dyn[65] != 0);
    for (size_t i = 0; i < 255; ++i) {
        const uint8_t b0 = dyn[64 + i * 2];
        const uint8_t b1 = dyn[64 + i * 2 + 1];
        if (b0 == 0 && b1 == 0) break;
        const uint8_t hi = isBe ? b0 : b1;
        const uint8_t lo = isBe ? b1 : b0;
        if (hi != 0) {
            err = "VHD parent name invalid";
            return false;
        }
        hint.push_back(static_cast<char>(lo));
    }
    // Fallback: MS VHD Parent Locator Entries (+576, 8 x 24B) "W2ru" relative UTF-16LE path.
    if (hint.empty()) {
        for (size_t i = 0; i < 8; ++i) {
            const uint8_t* loc = dyn + 576 + i * 24;
            if (std::memcmp(loc, "W2ru", 4) != 0) continue;
            const uint32_t dataLen = readBe32(loc + 8);
            const uint64_t dataOff = readBe64(loc + 16);
            if (dataLen == 0 || (dataLen % 2) != 0 || dataLen > 512 ||
                dataOff > fileSize || dataLen > fileSize - dataOff) {
                continue;
            }
            std::vector<uint8_t> raw(dataLen);
            if (!backing.read(dataOff, raw.data(), raw.size())) continue;
            std::string candidate;
            bool asciiOk = true;
            for (size_t j = 0; j + 1 < raw.size(); j += 2) {
                if (raw[j] == 0 && raw[j + 1] == 0) break;
                if (raw[j + 1] != 0) {
                    asciiOk = false;
                    break;
                }
                candidate.push_back(static_cast<char>(raw[j]));
            }
            if (asciiOk && !candidate.empty()) {
                hint = std::move(candidate);
                break;
            }
        }
    }
    if (!sanitizeSiblingFilename(hint)) {
        err = "VHD parent name invalid";
        return false;
    }
    return true;
}

struct EncryptedDmgV2Keys {
    uint32_t keyBits = 0;
    uint32_t blockSize = 0;
    uint64_t dataSize = 0;
    uint64_t dataOffset = 0;
    uint8_t aesKey[32]{};
    uint8_t hmacKey[20]{};

    ~EncryptedDmgV2Keys() {
        volatile uint8_t* p = aesKey;
        for (size_t i = 0; i < sizeof(aesKey); ++i) p[i] = 0;
        volatile uint8_t* q = hmacKey;
        for (size_t i = 0; i < sizeof(hmacKey); ++i) q[i] = 0;
    }
};

bool unwrapEncryptedDmgV2Header(const uint8_t* hdr, size_t hdrLen, uint64_t totalFileSize,
                                const std::string& password, bool enforceRamCap,
                                EncryptedDmgV2Keys& out, std::string& err) {
    if (!isEncryptedDmg(hdr, hdrLen) || hdrLen < 512) {
        err = "not a v2 encrypted DMG (encrcdsa)";
        return false;
    }
    if (password.empty()) {
        err = "encrypted DMG requires a password";
        return false;
    }
    const uint32_t keyBits = readBe32(hdr + 28);
    const uint32_t blockSize = readBe32(hdr + 40);
    const uint64_t dataSize = readBe64(hdr + 48);
    const uint64_t dataOffset = readBe64(hdr + 56);
    const uint32_t kdfIters = readBe32(hdr + 88);
    const uint32_t saltLen = readBe32(hdr + 92);
    const uint32_t blobIvLen = readBe32(hdr + 128);
    const uint32_t blobKeyBits = readBe32(hdr + 164);
    const uint32_t blobAlgo = readBe32(hdr + 168);
    const uint32_t blobLen = readBe32(hdr + 172);
    if ((keyBits != 128u && keyBits != 256u) || blockSize == 0 || (blockSize % 16) != 0 ||
        blockSize > (1u << 20) || dataOffset >= totalFileSize || dataSize == 0 ||
        dataSize > totalFileSize - dataOffset ||
        (enforceRamCap && dataSize > kVhdFamilyMaxExpandBytes) ||
        kdfIters == 0 || kdfIters > 10000000u || saltLen == 0 || saltLen > 32u ||
        (blobIvLen != 8u && blobIvLen != 16u) || blobLen < 40u || blobLen > 128u ||
        176u + blobLen > hdrLen) {
        err = "encrypted DMG v2 header fields out of bounds";
        return false;
    }

    const size_t wrapKeyBytes = (blobKeyBits == 192u) ? 24u : (blobKeyBits == 256u ? 32u : 16u);
    std::vector<uint8_t> derivedKey(wrapKeyBytes);
    if (mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA1,
                                      reinterpret_cast<const unsigned char*>(password.data()),
                                      password.size(), hdr + 96, saltLen, kdfIters,
                                      static_cast<uint32_t>(derivedKey.size()), derivedKey.data()) != 0) {
        err = "encrypted DMG PBKDF2 derivation failed";
        return false;
    }

    std::vector<uint8_t> unwrapped(blobLen, 0);
    if (blobAlgo == 17u && wrapKeyBytes == 24u && blobIvLen == 8u && (blobLen % 8) == 0) {
        mbedtls_des3_context des3;
        mbedtls_des3_init(&des3);
        uint8_t iv[8]{};
        std::memcpy(iv, hdr + 132, 8);
        mbedtls_des3_set3key_dec(&des3, derivedKey.data());
        mbedtls_des3_crypt_cbc(&des3, MBEDTLS_DES_DECRYPT, blobLen, iv, hdr + 176, unwrapped.data());
        mbedtls_des3_free(&des3);
    } else if ((wrapKeyBytes == 16u || wrapKeyBytes == 32u) && blobIvLen == 16u && (blobLen % 16) == 0) {
        mbedtls_aes_context aes;
        mbedtls_aes_init(&aes);
        uint8_t iv[16]{};
        std::memcpy(iv, hdr + 132, 16);
        mbedtls_aes_setkey_dec(&aes, derivedKey.data(), static_cast<unsigned int>(wrapKeyBytes * 8));
        mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_DECRYPT, blobLen, iv, hdr + 176, unwrapped.data());
        mbedtls_aes_free(&aes);
    } else {
        err = "unsupported encrypted DMG keyblob algorithm";
        return false;
    }

    const size_t aesKeyLen = keyBits / 8u;
    if (unwrapped.size() < aesKeyLen + 20u) {
        err = "unwrapped DMG keyblob too short";
        return false;
    }
    out.keyBits = keyBits;
    out.blockSize = blockSize;
    out.dataSize = dataSize;
    out.dataOffset = dataOffset;
    std::memcpy(out.aesKey, unwrapped.data(), aesKeyLen);
    std::memcpy(out.hmacKey, unwrapped.data() + aesKeyLen, 20u);

    volatile uint8_t* dp = derivedKey.data();
    for (size_t i = 0; i < derivedKey.size(); ++i) dp[i] = 0;
    volatile uint8_t* up = unwrapped.data();
    for (size_t i = 0; i < unwrapped.size(); ++i) up[i] = 0;
    return true;
}

void decryptEncryptedDmgChunk(mbedtls_aes_context& dataAes, const mbedtls_md_info_t* sha1Info,
                              const uint8_t hmacKey[20], uint64_t chunkIndex,
                              const uint8_t* enc, size_t chunkLen, uint8_t* plain) {
    const size_t aligned = (chunkLen / 16u) * 16u;
    uint8_t cBe[4] = {
        static_cast<uint8_t>((chunkIndex >> 24) & 0xFF),
        static_cast<uint8_t>((chunkIndex >> 16) & 0xFF),
        static_cast<uint8_t>((chunkIndex >> 8) & 0xFF),
        static_cast<uint8_t>(chunkIndex & 0xFF)
    };
    uint8_t hmacOut[20]{};
    mbedtls_md_hmac(sha1Info, hmacKey, 20, cBe, 4, hmacOut);
    uint8_t iv[16]{};
    std::memcpy(iv, hmacOut, 16);
    if (aligned > 0) {
        mbedtls_aes_crypt_cbc(&dataAes, MBEDTLS_AES_DECRYPT, aligned, iv, enc, plain);
    }
    if (chunkLen > aligned) {
        std::memcpy(plain + aligned, enc + aligned, chunkLen - aligned);
    }
}

class EncryptedDmgByteSource final : public ByteSource {
public:
    EncryptedDmgByteSource(std::unique_ptr<ByteSource> backing, const EncryptedDmgV2Keys& keys)
        : backing_(std::move(backing)),
          sha1Info_(mbedtls_md_info_from_type(MBEDTLS_MD_SHA1)) {
        keys_.keyBits = keys.keyBits;
        keys_.blockSize = keys.blockSize;
        keys_.dataSize = keys.dataSize;
        keys_.dataOffset = keys.dataOffset;
        std::memcpy(keys_.aesKey, keys.aesKey, sizeof(keys_.aesKey));
        std::memcpy(keys_.hmacKey, keys.hmacKey, sizeof(keys_.hmacKey));
        mbedtls_aes_init(&dataAes_);
        mbedtls_aes_setkey_dec(&dataAes_, keys_.aesKey, keys_.keyBits);
    }

    ~EncryptedDmgByteSource() override {
        mbedtls_aes_free(&dataAes_);
    }

    bool read(uint64_t offset, uint8_t* buf, size_t len) override {
        if (len == 0) return true;
        if (!buf || offset > keys_.dataSize || len > keys_.dataSize - offset) {
            lastErr_ = "encrypted DMG read out of range";
            return false;
        }
        size_t done = 0;
        while (done < len) {
            const uint64_t pos = offset + done;
            const uint64_t chunkIdx = pos / keys_.blockSize;
            const uint64_t inChunk = pos % keys_.blockSize;
            const uint64_t chunkStart = chunkIdx * keys_.blockSize;
            const size_t chunkLen = static_cast<size_t>(
                std::min<uint64_t>(keys_.blockSize, keys_.dataSize - chunkStart));
            const size_t take = static_cast<size_t>(
                std::min<uint64_t>(len - done, chunkLen - inChunk));

            const std::vector<uint8_t>* cached = chunkCache_.get(chunkIdx);
            if (!cached) {
                std::vector<uint8_t> enc(chunkLen);
                if (!backing_->read(keys_.dataOffset + chunkStart, enc.data(), enc.size())) {
                    lastErr_ = backing_->lastError();
                    return false;
                }
                std::vector<uint8_t> plain(chunkLen, 0);
                decryptEncryptedDmgChunk(dataAes_, sha1Info_, keys_.hmacKey, chunkIdx,
                                         enc.data(), chunkLen, plain.data());
                chunkCache_.put(chunkIdx, std::move(plain));
                cached = chunkCache_.get(chunkIdx);
                if (!cached) return false;
            }
            std::memcpy(buf + done, cached->data() + static_cast<size_t>(inChunk), take);
            done += take;
        }
        return true;
    }

    uint64_t size() const override { return keys_.dataSize; }
    std::string lastError() const override { return lastErr_; }

private:
    std::unique_ptr<ByteSource> backing_;
    EncryptedDmgV2Keys keys_;
    mbedtls_aes_context dataAes_{};
    const mbedtls_md_info_t* sha1Info_ = nullptr;
    TableLru chunkCache_{32};
    std::string lastErr_;
};

} // namespace

std::unique_ptr<ByteSource> openVirtualDiskByteSourceDepth(const std::string& path,
                                                           std::string& err,
                                                           std::vector<std::string>& visited,
                                                           uint32_t* outSectorSize) {
    err.clear();
    if (outSectorSize) *outSectorSize = 512u;
    std::string ioErr;
    auto backing = openFileByteSource(path, ioErr);
    if (!backing) return nullptr;
    const uint64_t fileSize = backing->size();
    if (fileSize == 0) return nullptr;

    uint8_t magic[80]{};
    const size_t probeLen = static_cast<size_t>(std::min<uint64_t>(fileSize, sizeof(magic)));
    if (!backing->read(0, magic, probeLen)) return nullptr;

    // VHDX handles its own visited cycle/depth guard so openVhdxByteSource works standalone too.
    if (probeLen >= 8 && std::memcmp(magic, "vhdxfile", 8) == 0) {
        return openVhdxByteSourceDepth(path, err, visited, outSectorSize);
    }

    if (visited.size() >= kMaxVirtualDiskChainDepth) {
        err = "virtual disk parent chain exceeds maximum depth";
        return nullptr;
    }
    std::error_code ec;
    const auto canon = std::filesystem::weakly_canonical(utf8Path(path), ec);
    const std::string key = ec ? path : pathToUtf8(canon);
    for (const auto& seen : visited) {
        if (seen == key) {
            err = "virtual disk parent cycle detected";
            return nullptr;
        }
    }
    VhdVisitGuard visitGuard(visited, key);

    // VMware text-descriptor .vmdk files are often <512 bytes; probe before binary size check.
    const size_t bomSkip =
        (probeLen >= 3 && magic[0] == 0xEF && magic[1] == 0xBB && magic[2] == 0xBF) ? 3u : 0u;
    if (fileSize <= (64u << 10) && probeLen >= bomSkip + 21 &&
        std::memcmp(magic + bomSkip, "# Disk DescriptorFile", 21) == 0) {
        return openVmdkDescriptorStreaming(std::move(backing), path, err, visited);
    }

    if (fileSize < kVhdFooter) return nullptr;

    if (isEncryptedDmg(magic, probeLen)) {
        err = "encrypted DMG requires a password";
        return nullptr;
    }
    if (std::memcmp(magic, "KDMV", 4) == 0) {
        return openVmdkStreaming(std::move(backing), path, err, visited);
    }
    if (std::memcmp(magic, "QFI\xfb", 4) == 0) {
        return openQcow2Streaming(std::move(backing), path, err, visited);
    }
    if (fileSize >= 68 && readLe32(magic + 64) == 0xBEDA107Fu) {
        return openVdiStreaming(std::move(backing), path, err, visited);
    }
    {
        uint8_t kolyProbe[4]{};
        if (backing->read(fileSize - kDmgKoly, kolyProbe, sizeof(kolyProbe)) &&
            std::memcmp(kolyProbe, "koly", 4) == 0) {
            return openDmgStreaming(std::move(backing), err);
        }
    }

    // Check Connectix VHD footer at EOF.
    uint8_t footer[kVhdFooter]{};
    if (!backing->read(fileSize - kVhdFooter, footer, kVhdFooter)) return nullptr;
    if (std::memcmp(footer, "conectix", 8) != 0) return nullptr;
    if (readBe32(footer + 0x40) != onesComplementSum(footer, kVhdFooter, 0x40, 4)) return nullptr;

    const uint32_t diskType = readBe32(footer + 0x3C);
    const uint64_t virtualSize = readBe64(footer + 0x30);
    if (virtualSize == 0 || (virtualSize % 512) != 0) return nullptr;

    if (diskType == kVhdTypeFixed) {
        if (virtualSize > fileSize - kVhdFooter) return nullptr;
        return std::make_unique<FixedVhdByteSource>(std::move(backing), virtualSize);
    }
    if (diskType != kVhdTypeDynamic && diskType != kVhdTypeDifferencing) {
        return nullptr;
    }
    const uint64_t dataOffset = readBe64(footer + 0x10);
    if (fileSize < kDynHeader || dataOffset > fileSize - kDynHeader) return nullptr;
    uint8_t dyn[kDynHeader]{};
    if (!backing->read(dataOffset, dyn, kDynHeader)) return nullptr;
    if (std::memcmp(dyn, "cxsparse", 8) != 0) return nullptr;
    if (readBe32(dyn + 36) != onesComplementSum(dyn, kDynHeader, 36, 4)) return nullptr;

    std::unique_ptr<ByteSource> parent;
    if (diskType == kVhdTypeDifferencing) {
        std::string hint;
        if (!extractVhdParentHint(dyn, *backing, fileSize, hint, err)) return nullptr;
        const std::string parentPath =
            pathToUtf8(utf8Path(path).parent_path() / utf8Path(hint));
        if (parentPath.empty() || isHttpUrl(parentPath) || parentPath == path) {
            err = "VHD parent path invalid";
            return nullptr;
        }
        std::string perr;
        parent = openVirtualDiskByteSourceDepth(parentPath, perr, visited, nullptr);
        if (!parent) {
            err = perr.empty() ? "VHD parent image could not be opened" : perr;
            return nullptr;
        }
        if (parent->size() != virtualSize) {
            err = "VHD parent virtual size mismatch";
            return nullptr;
        }
    }

    const uint64_t tableOffset = readBe64(dyn + 16);
    const uint32_t entries = readBe32(dyn + 28);
    const uint32_t blockSize = readBe32(dyn + 32);
    if (blockSize < 512 || blockSize > (2u << 20) || (blockSize & (blockSize - 1)) != 0) return nullptr;
    if (entries == 0 || entries > (4u << 20)) return nullptr;
    const uint64_t batBytes = static_cast<uint64_t>(entries) * 4ull;
    if (tableOffset > fileSize || batBytes > fileSize - tableOffset) return nullptr;

    uint32_t bitmapBytes = ((blockSize / 512) + 7) / 8;
    bitmapBytes = (bitmapBytes + 511) / 512 * 512;

    std::vector<uint8_t> rawBat(static_cast<size_t>(batBytes));
    if (!backing->read(tableOffset, rawBat.data(), rawBat.size())) return nullptr;
    std::vector<uint32_t> bat(entries);
    for (uint32_t i = 0; i < entries; ++i) {
        const uint32_t sec = readBe32(rawBat.data() + static_cast<size_t>(i) * 4);
        bat[i] = sec;
        if (sec == 0xFFFFFFFFu) continue;
        const uint64_t virtOff = static_cast<uint64_t>(i) * blockSize;
        if (virtOff >= virtualSize) break;
        const uint64_t chunk = std::min<uint64_t>(blockSize, virtualSize - virtOff);
        const uint64_t dataOff = static_cast<uint64_t>(sec) * 512ull + bitmapBytes;
        if (dataOff > fileSize || chunk > fileSize - dataOff) {
            err = "dynamic VHD block out of range";
            return nullptr;
        }
    }
    return std::make_unique<DynamicVhdByteSource>(std::move(backing), virtualSize, blockSize,
                                                  bitmapBytes, std::move(bat), std::move(parent));
}

std::unique_ptr<ByteSource> openVirtualDiskByteSource(const std::string& path, std::string& err,
                                                      uint32_t* outSectorSize) {
    std::vector<std::string> visited;
    return openVirtualDiskByteSourceDepth(path, err, visited, outSectorSize);
}

std::unique_ptr<ByteSource> openEncryptedDmgByteSource(const std::string& path,
                                                       const std::string& password,
                                                       std::string& err) {
    err.clear();
    std::string ioErr;
    auto backing = openFileByteSource(path, ioErr);
    if (!backing) {
        err = ioErr.empty() ? "could not open encrypted DMG file" : ioErr;
        return nullptr;
    }
    const uint64_t fileSize = backing->size();
    if (fileSize < 512) {
        err = "not a v2 encrypted DMG (encrcdsa)";
        return nullptr;
    }
    uint8_t hdr[512]{};
    if (!backing->read(0, hdr, sizeof(hdr))) {
        err = "encrypted DMG header read failed";
        return nullptr;
    }
    EncryptedDmgV2Keys keys;
    if (!unwrapEncryptedDmgV2Header(hdr, sizeof(hdr), fileSize, password, false, keys, err)) {
        return nullptr;
    }
    auto decSrc = std::make_unique<EncryptedDmgByteSource>(std::move(backing), keys);
    if (keys.dataSize >= kDmgKoly) {
        uint8_t kolyProbe[4]{};
        if (decSrc->read(keys.dataSize - kDmgKoly, kolyProbe, sizeof(kolyProbe)) &&
            std::memcmp(kolyProbe, "koly", 4) == 0) {
            std::string dmgErr;
            auto udif = openDmgStreaming(std::move(decSrc), dmgErr);
            if (!udif) {
                err = dmgErr.empty() ? "encrypted UDIF inner DMG invalid" : dmgErr;
                return nullptr;
            }
            return udif;
        }
    }
    return decSrc;
}

bool isEncryptedDmg(const uint8_t* head, size_t len) {
    return head && len >= 12 && std::memcmp(head, "encrcdsa", 8) == 0 && readBe32(head + 8) == 2u;
}

bool extractEncryptedDmgPayload(const uint8_t* image, size_t n, const std::string& password,
                                std::vector<uint8_t>& payload, std::string& err) {
    payload.clear();
    EncryptedDmgV2Keys keys;
    if (!unwrapEncryptedDmgV2Header(image, n, n, password, true, keys, err)) {
        return false;
    }

    std::vector<uint8_t> decryptedDmg(static_cast<size_t>(keys.dataSize), 0);
    mbedtls_aes_context dataAes;
    mbedtls_aes_init(&dataAes);
    mbedtls_aes_setkey_dec(&dataAes, keys.aesKey, keys.keyBits);
    const mbedtls_md_info_t* sha1Info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);

    const uint64_t numChunks = (keys.dataSize + keys.blockSize - 1) / keys.blockSize;
    for (uint64_t c = 0; c < numChunks; ++c) {
        const size_t off = static_cast<size_t>(c * keys.blockSize);
        const size_t chunkLen = static_cast<size_t>(
            std::min<uint64_t>(keys.blockSize, keys.dataSize - off));
        decryptEncryptedDmgChunk(dataAes, sha1Info, keys.hmacKey, c,
                                 image + keys.dataOffset + off, chunkLen,
                                 decryptedDmg.data() + off);
    }
    mbedtls_aes_free(&dataAes);

    if (decryptedDmg.size() >= kDmgKoly &&
        std::memcmp(decryptedDmg.data() + decryptedDmg.size() - kDmgKoly, "koly", 4) == 0) {
        return extractDmgPayload(decryptedDmg.data(), decryptedDmg.size(), payload, err);
    }
    payload = std::move(decryptedDmg);
    return true;
}

} // namespace byteback
