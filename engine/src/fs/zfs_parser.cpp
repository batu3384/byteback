// ZFS read-only recovery parser — see include/fs/zfs_parser.h for scope.
// Format facts from OpenZFS 2.2.x sys/ headers; no implementation code copied.

#include "fs/zfs_parser.h"
#include "byteback_db.h"
#include "byteback_io.h"
#include "crypto/byteback_sha256.h"
#include "lz4.h"
#include "zlib.h"
#include "zstd.h"
#include <mbedtls/ccm.h>
#include <mbedtls/gcm.h>
#include <mbedtls/pkcs5.h>

#include <algorithm>
#include <cstring>
#include <map>
#include <set>

namespace byteback {

// nvlist / uberblock / blkptr / lzjb / fletcher4 primitives — included inside
// namespace byteback so they land in byteback::zfs.
#include "zfs_core.inc"

namespace zfs {

namespace {

constexpr uint64_t kMaxResidentDecryptedBytes = 64ull << 20; // 64 MiB
constexpr const char kZfsHkdfInfo[] = "ZFS encryption key";

void scrubMem(void* p, size_t n) {
    if (!p || n == 0) return;
    volatile uint8_t* q = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) q[i] = 0;
}

void scrubVec(std::vector<uint8_t>& v) {
    if (!v.empty()) {
        scrubMem(v.data(), v.size());
        v.clear();
    }
}

// ---- Pure-C++ FIPS 180-4 SHA-512 -------------------------------------------

inline uint64_t rotr64(uint64_t x, unsigned n) {
    return (x >> n) | (x << (64u - n));
}

constexpr uint64_t kSha512K[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

struct Sha512State {
    uint64_t h[8]{};
    uint8_t buf[128]{};
    size_t bufLen = 0;
    uint64_t totalLow = 0;
    uint64_t totalHigh = 0;

    Sha512State() { reset(); }
    ~Sha512State() {
        scrubMem(h, sizeof(h));
        scrubMem(buf, sizeof(buf));
    }

    void reset() {
        h[0] = 0x6a09e667f3bcc908ULL;
        h[1] = 0xbb67ae8584caa73bULL;
        h[2] = 0x3c6ef372fe94f82bULL;
        h[3] = 0xa54ff53a5f1d36f1ULL;
        h[4] = 0x510e527fade682d1ULL;
        h[5] = 0x9b05688c2b3e6c1fULL;
        h[6] = 0x1f83d9abfb41bd6bULL;
        h[7] = 0x5be0cd19137e2179ULL;
        bufLen = 0;
        totalLow = 0;
        totalHigh = 0;
    }

    void compress(const uint8_t block[128]) {
        uint64_t w[80]{};
        for (int i = 0; i < 16; ++i) w[i] = rdBe64(block + i * 8);
        for (int i = 16; i < 80; ++i) {
            const uint64_t s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7);
            const uint64_t s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint64_t a = h[0], b = h[1], c = h[2], d = h[3];
        uint64_t e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 80; ++i) {
            const uint64_t S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
            const uint64_t ch = (e & f) ^ ((~e) & g);
            const uint64_t temp1 = hh + S1 + ch + kSha512K[i] + w[i];
            const uint64_t S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
            const uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
            const uint64_t temp2 = S0 + maj;
            hh = g; g = f; f = e; e = d + temp1;
            d = c; c = b; b = a; a = temp1 + temp2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d;
        h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
        scrubMem(w, sizeof(w));
    }

    void update(const uint8_t* data, size_t len) {
        if (!data || len == 0) return;
        const uint64_t addLow = static_cast<uint64_t>(len) << 3;
        const uint64_t addHigh = static_cast<uint64_t>(len) >> 61;
        if (totalLow + addLow < totalLow) ++totalHigh;
        totalLow += addLow;
        totalHigh += addHigh;

        size_t pos = 0;
        if (bufLen > 0) {
            const size_t need = std::min<size_t>(128u - bufLen, len);
            std::memcpy(buf + bufLen, data, need);
            bufLen += need;
            pos += need;
            if (bufLen == 128u) {
                compress(buf);
                bufLen = 0;
            }
        }
        while (pos + 128u <= len) {
            compress(data + pos);
            pos += 128u;
        }
        if (pos < len) {
            bufLen = len - pos;
            std::memcpy(buf, data + pos, bufLen);
        }
    }

    void finish(uint8_t out[64]) {
        buf[bufLen++] = 0x80u;
        if (bufLen > 112u) {
            std::memset(buf + bufLen, 0, 128u - bufLen);
            compress(buf);
            bufLen = 0;
        }
        std::memset(buf + bufLen, 0, 112u - bufLen);
        for (int i = 0; i < 8; ++i) {
            buf[112 + i] = static_cast<uint8_t>((totalHigh >> (56 - i * 8)) & 0xFFu);
            buf[120 + i] = static_cast<uint8_t>((totalLow >> (56 - i * 8)) & 0xFFu);
        }
        compress(buf);
        for (int i = 0; i < 8; ++i) {
            for (int b = 0; b < 8; ++b) {
                out[i * 8 + b] = static_cast<uint8_t>((h[i] >> (56 - b * 8)) & 0xFFu);
            }
        }
    }
};

size_t cryptSuiteKeyBytes(uint64_t suite) {
    switch (suite) {
    case kCryptAes128Ccm:
    case kCryptAes128Gcm:
        return 16u;
    case kCryptAes192Ccm:
    case kCryptAes192Gcm:
        return 24u;
    case kCryptAes256Ccm:
    case kCryptAes256Gcm:
        return 32u;
    default:
        return 0u;
    }
}

bool cryptSuiteIsCcm(uint64_t suite) {
    return suite == kCryptAes128Ccm || suite == kCryptAes192Ccm || suite == kCryptAes256Ccm;
}

bool parseHexBytes(const std::string& s, std::vector<uint8_t>& out) {
    if (s.size() != 32u && s.size() != 48u && s.size() != 64u) return false;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    out.clear();
    out.reserve(s.size() / 2);
    for (size_t i = 0; i < s.size(); i += 2) {
        const int hi = nib(s[i]);
        const int lo = nib(s[i + 1]);
        if (hi < 0 || lo < 0) {
            scrubVec(out);
            return false;
        }
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

bool deriveBlockKey(const Blkptr& bp, const ZfsCryptoKey& key, std::vector<uint8_t>& blockKeyOut) {
    const size_t klen = key.key.size();
    if (klen != 16u && klen != 24u && klen != 32u) return false;
    if (!key.derivePerBlockKey) {
        blockKeyOut = key.key;
        return true;
    }
    blockKeyOut.assign(klen, 0);
    if (!hkdfSha512(key.key.data(), klen,
                    bp.cryptSalt, sizeof(bp.cryptSalt),
                    reinterpret_cast<const uint8_t*>(kZfsHkdfInfo),
                    sizeof(kZfsHkdfInfo) - 1u,
                    blockKeyOut.data(), klen)) {
        scrubVec(blockKeyOut);
        return false;
    }
    return true;
}

// OpenZFS DMU object types whose dnode bonus buffer is encrypted in DMU_OT_DNODE blocks.
bool isEncryptedBonusType(uint8_t bonustype) {
    // DMU_OT_ZNODE = 17, DMU_OT_PLAIN_FILE_CONTENTS = 19, DMU_OT_SA = 44
    return bonustype == 17u || bonustype == 19u || bonustype == 44u;
}

// Split a DMU_OT_DNODE block into unencrypted AAD slices (core dnode headers, blkptrs,
// spill ptrs, non-encrypted bonuses) and encrypted bonus slices per zio_crypt_do_dnode_helper.
struct DnodeSlice {
    size_t offset = 0;
    size_t length = 0;
};

bool partitionDnodeBlock(const uint8_t* block, size_t blockLen,
                         std::vector<uint8_t>& aadOut,
                         std::vector<uint8_t>& cryptOut,
                         std::vector<DnodeSlice>& cryptSlicesOut) {
    aadOut.clear();
    cryptOut.clear();
    cryptSlicesOut.clear();
    if (!block || blockLen == 0 || (blockLen % 512u) != 0) return false;

    size_t pos = 0;
    while (pos < blockLen) {
        const uint8_t* slot = block + pos;
        const uint8_t dnType = slot[0];
        const uint8_t nblkptr = slot[3];
        const uint8_t bonustype = slot[4];
        const uint8_t dnFlags = slot[7];
        const uint16_t bonuslen = static_cast<uint16_t>(slot[10] | (slot[11] << 8));
        const uint8_t extraSlots = slot[12];
        const size_t slotBytes = (1u + static_cast<size_t>(extraSlots)) * 512u;
        if (pos + slotBytes > blockLen) return false;

        if (dnType == 0u) {
            // Free dnode slot: entire slot is unencrypted AAD.
            aadOut.insert(aadOut.end(), slot, slot + slotBytes);
            pos += slotBytes;
            continue;
        }

        const unsigned nb = (nblkptr == 0u) ? 1u : static_cast<unsigned>(nblkptr);
        const size_t hdrAndBps = 64u + static_cast<size_t>(nb) * 128u;
        const bool hasSpill = (dnFlags & 0x04u) != 0u;
        const size_t spillBytes = hasSpill ? 128u : 0u;
        if (hdrAndBps + spillBytes > slotBytes) return false;

        // 1. Core header (64B) + dn_blkptr[0..nb-1] are always unencrypted AAD.
        aadOut.insert(aadOut.end(), slot, slot + hdrAndBps);

        // 2. Bonus region between blkptrs and optional spill blkptr.
        const size_t bonusRegionLen = slotBytes - hdrAndBps - spillBytes;
        if (bonusRegionLen > 0u) {
            if (bonuslen > 0u && isEncryptedBonusType(bonustype)) {
                cryptSlicesOut.push_back({pos + hdrAndBps, bonusRegionLen});
                cryptOut.insert(cryptOut.end(), slot + hdrAndBps,
                                slot + hdrAndBps + bonusRegionLen);
            } else {
                aadOut.insert(aadOut.end(), slot + hdrAndBps,
                              slot + hdrAndBps + bonusRegionLen);
            }
        }

        // 3. Optional 128-byte spill blkptr is unencrypted AAD.
        if (hasSpill) {
            aadOut.insert(aadOut.end(), slot + slotBytes - 128u, slot + slotBytes);
        }
        pos += slotBytes;
    }
    return true;
}

// ---- dnode parsing --------------------------------------------------------

struct Dnode {
    uint8_t type = 0;
    uint8_t indblkshift = 0;
    uint8_t nlevels = 0;
    uint8_t nblkptr = 0;
    uint8_t bonustype = 0;
    uint8_t compress = 0;
    uint16_t datablkszsec = 0;
    uint16_t bonuslen = 0;
    uint8_t extraSlots = 0;
    uint64_t maxblkid = 0;
    Blkptr blkptrs[3];
    uint8_t bonus[320]{}; // bytes 192..512 of the dnode slot
};

bool parseDnode(const uint8_t slot[512], Dnode& dn) {
    dn.type = slot[0];
    dn.indblkshift = slot[1];
    dn.nlevels = slot[2];
    dn.nblkptr = slot[3];
    dn.bonustype = slot[4];
    dn.compress = slot[6];
    dn.datablkszsec = static_cast<uint16_t>(slot[8] | (slot[9] << 8));
    dn.bonuslen = static_cast<uint16_t>(slot[10] | (slot[11] << 8));
    dn.extraSlots = slot[12];
    dn.maxblkid = rdLe64(slot + 16);
    const unsigned nb = dn.nblkptr == 0 ? 1 : dn.nblkptr;
    for (unsigned i = 0; i < nb && i < 3; ++i)
        decodeBlkptr(slot + 64 + i * 128, dn.blkptrs[i]);
    if (dn.bonuslen > sizeof(dn.bonus)) return false;
    // bonus follows the blkptr array: 64-byte core + nblkptr * 128
    const size_t bonusOff = 64 + static_cast<size_t>(nb) * 128;
    if (bonusOff + dn.bonuslen <= 512)
        std::memcpy(dn.bonus, slot + bonusOff, dn.bonuslen);
    else
        dn.bonuslen = 0;
    return true;
}

// ---- object graph walker ---------------------------------------------------

class ObjsetReader {
public:
    ObjsetReader(DiskReader& reader, uint64_t partStart)
        : reader_(reader), partStart_(partStart) {
        vdevs_.push_back({0, &reader, partStart});
    }
    ObjsetReader(std::vector<ZfsVdevSource> vdevs, const ZfsCryptoKey* cryptoKey = nullptr)
        : reader_(*vdevs.front().reader), partStart_(vdevs.front().partStart),
          vdevs_(std::move(vdevs)), cryptoKey_(cryptoKey) {}

    void setCryptoKey(const ZfsCryptoKey* key) { cryptoKey_ = key; }
    bool hasCryptoKey() const { return cryptoKey_ != nullptr && !cryptoKey_->key.empty(); }
    const ZfsCryptoKey* cryptoKey() const { return cryptoKey_; }

    const ZfsVdevSource* findVdev(uint64_t vdevId) const {
        for (const auto& v : vdevs_) {
            if (v.vdevId == vdevId && v.reader) return &v;
        }
        return nullptr;
    }

    // Read and decompress the block a blkptr points at. Supports multi-vdev pools
    static bool decompressPayload(uint8_t compress, const std::vector<uint8_t>& raw,
                                  uint64_t lsize, std::vector<uint8_t>& out) {
        if (lsize == 0 || lsize > (128ull << 20)) return false;
        if (compress == kCompOff || compress == kCompInherit || compress == 0) {
            out.assign(static_cast<size_t>(lsize), 0);
            const size_t copyN = std::min<size_t>(raw.size(), out.size());
            if (copyN > 0) std::memcpy(out.data(), raw.data(), copyN);
            return true;
        }
        if (compress == kCompEmpty) {
            out.assign(static_cast<size_t>(lsize), 0);
            return true;
        }
        if (compress == kCompLz4) {
            out.resize(static_cast<size_t>(lsize));
            if (raw.size() < 4) return false;
            const uint32_t clen = (static_cast<uint32_t>(raw[0]) << 24) |
                                  (static_cast<uint32_t>(raw[1]) << 16) |
                                  (static_cast<uint32_t>(raw[2]) << 8) |
                                  static_cast<uint32_t>(raw[3]);
            if (clen == 0 || 4ull + static_cast<uint64_t>(clen) > raw.size()) return false;
            const int got = LZ4_decompress_safe(
                reinterpret_cast<const char*>(raw.data() + 4),
                reinterpret_cast<char*>(out.data()),
                static_cast<int>(clen), static_cast<int>(out.size()));
            if (got != static_cast<int>(out.size())) {
                if (got < 0) return false;
                out.resize(static_cast<size_t>(got));
            }
            return true;
        }
        if (compress == kCompLzjb) {
            out.resize(static_cast<size_t>(lsize));
            return lzjbDecompress(raw.data(), raw.size(), out.data(), out.size());
        }
        if (compress >= kCompGzip1 && compress <= kCompGzip9) {
            out.resize(static_cast<size_t>(lsize));
            uLongf dstlen = static_cast<uLongf>(out.size());
            if (::uncompress(out.data(), &dstlen, raw.data(),
                             static_cast<uLong>(raw.size())) != Z_OK)
                return false;
            out.resize(static_cast<size_t>(dstlen));
            return true;
        }
        if (compress == kCompZle) {
            out.assign(static_cast<size_t>(lsize), 0);
            size_t ip = 0, op = 0;
            while (ip < raw.size() && op < out.size()) {
                int len = 1 + raw[ip++];
                if (len <= 64) {
                    if (ip + len > raw.size() || op + len > out.size()) return false;
                    std::memcpy(out.data() + op, raw.data() + ip, static_cast<size_t>(len));
                    ip += static_cast<size_t>(len);
                    op += static_cast<size_t>(len);
                } else {
                    len -= 64;
                    if (op + len > out.size()) return false;
                    op += static_cast<size_t>(len);
                }
            }
            return true;
        }
        if (compress == kCompZstd) {
            const uint8_t* framePtr = nullptr;
            size_t frameLen = 0;
            if (raw.size() >= 4 && raw[0] == 0x28 && raw[1] == 0xB5 &&
                raw[2] == 0x2F && raw[3] == 0xFD) {
                framePtr = raw.data();
                frameLen = raw.size();
            } else {
                if (raw.size() < 12) return false;
                const uint32_t csize = (static_cast<uint32_t>(raw[0]) << 24) |
                                       (static_cast<uint32_t>(raw[1]) << 16) |
                                       (static_cast<uint32_t>(raw[2]) << 8) |
                                       static_cast<uint32_t>(raw[3]);
                framePtr = raw.data() + 8;
                frameLen = (csize > 0 && 8ull + static_cast<uint64_t>(csize) <= raw.size())
                               ? static_cast<size_t>(csize)
                               : (raw.size() - 8u);
            }
            out.resize(static_cast<size_t>(lsize));
            const size_t got = ZSTD_decompress(out.data(), out.size(), framePtr, frameLen);
            if (ZSTD_isError(got)) return false;
            out.resize(got);
            return true;
        }
        return false;
    }

    // Read raw physical bytes for DVA `d` of `bp`. When DVA `d` is a gang block
    // (OpenZFS DVA_GET_GANG or blk_prop bit 60), reads the 512-byte zio_gbh_phys_t
    // gang block header and recursively concatenates up to 3 child blkptr_t payloads
    // (bounded to depth <= 8).
    bool readRawDva(const Blkptr& bp, int d, std::vector<uint8_t>& rawOut, unsigned depth) const {
        if (bp.embedded || d < 0 || d >= 3 || bp.dvaAsize[d] == 0) return false;
        const ZfsVdevSource* vdev = findVdev(bp.dvaVdev[d]);
        if (!vdev) return false;
        const uint64_t psize = bp.psize;
        if (psize == 0 || psize > (128ull << 20)) return false;

        const uint64_t phys = vdev->partStart + kDataStart + (bp.dvaOffset[d] << 9);
        if (!blkptrDvaIsGang(bp, d)) {
            rawOut.resize(static_cast<size_t>(psize));
            return readComplete(vdev->reader->readBytes(phys, static_cast<uint32_t>(psize), rawOut.data()), psize);
        }

        if (depth >= 8u) return false;
        uint8_t gbh[512]{};
        if (!readComplete(vdev->reader->readBytes(phys, sizeof(gbh), gbh), sizeof(gbh))) {
            return false;
        }
        // Validate zio_eck_t tail magic when present (0 tolerated on minimal fixtures).
        const uint64_t zecMagic = rdLe64(gbh + 472);
        if (zecMagic != 0 && zecMagic != kZecMagic) {
            return false;
        }
        rawOut.clear();
        rawOut.reserve(static_cast<size_t>(psize));
        bool anyChild = false;
        for (int c = 0; c < 3; ++c) {
            Blkptr childBp;
            decodeBlkptr(gbh + c * 128, childBp);
            if (childBp.embedded) return false;
            if (childBp.dvaAsize[0] == 0 && childBp.dvaAsize[1] == 0 && childBp.dvaAsize[2] == 0) {
                continue;
            }
            anyChild = true;
            if (childBp.psize == 0 || rawOut.size() + childBp.psize > psize) {
                return false;
            }
            std::vector<uint8_t> childRaw;
            bool childOk = false;
            for (int cd = 0; cd < 3; ++cd) {
                if (readRawDva(childBp, cd, childRaw, depth + 1u)) {
                    childOk = true;
                    break;
                }
            }
            if (!childOk || childRaw.size() != childBp.psize) return false;
            rawOut.insert(rawOut.end(), childRaw.begin(), childRaw.end());
        }
        return anyChild && rawOut.size() == psize;
    }

    // Flatten leaf physical runs of an uncompressed, unencrypted gang block.
    bool collectGangLeafRuns(const Blkptr& bp, uint64_t& fileOffCursor,
                             std::vector<ZfsNode::Run>& runsOut, unsigned depth = 0) const {
        if (bp.embedded || depth > 8u) return false;
        for (int d = 0; d < 3; ++d) {
            if (bp.dvaAsize[d] == 0) continue;
            const ZfsVdevSource* vd = findVdev(bp.dvaVdev[d]);
            if (!vd) continue;
            if (!blkptrDvaIsGang(bp, d)) {
                ZfsNode::Run r;
                r.vdevId = vd->vdevId;
                r.physByte = vd->partStart + kDataStart + (bp.dvaOffset[d] << 9);
                r.physBytes = bp.psize;
                r.logicalBytes = bp.psize;
                r.fileOffset = fileOffCursor;
                r.codec = kCompOff;
                runsOut.push_back(r);
                fileOffCursor += bp.psize;
                return true;
            }
            if (depth >= 8u) return false;
            uint8_t gbh[512]{};
            const uint64_t phys = vd->partStart + kDataStart + (bp.dvaOffset[d] << 9);
            if (!readComplete(vd->reader->readBytes(phys, sizeof(gbh), gbh), sizeof(gbh))) {
                continue;
            }
            const uint64_t zecMagic = rdLe64(gbh + 472);
            if (zecMagic != 0 && zecMagic != kZecMagic) continue;
            const size_t mark = runsOut.size();
            const uint64_t startOff = fileOffCursor;
            bool ok = true;
            bool anyChild = false;
            for (int c = 0; c < 3; ++c) {
                Blkptr childBp;
                decodeBlkptr(gbh + c * 128, childBp);
                if (childBp.embedded) { ok = false; break; }
                if (childBp.dvaAsize[0] == 0 && childBp.dvaAsize[1] == 0 && childBp.dvaAsize[2] == 0) {
                    continue;
                }
                anyChild = true;
                if (!collectGangLeafRuns(childBp, fileOffCursor, runsOut, depth + 1u)) {
                    ok = false;
                    break;
                }
            }
            if (ok && anyChild && (fileOffCursor - startOff) == bp.psize) return true;
            runsOut.resize(mark);
            fileOffCursor = startOff;
        }
        return false;
    }

    // Read and decompress the block a blkptr points at. Supports BP_IS_EMBEDDED,
    // BP_IS_GANG, multi-vdev pools (dvaVdev >= 0), and OpenZFS native AES-GCM/CCM
    // encrypted blocks (including AAD for dnodes).
    bool readBlock(const Blkptr& bp, std::vector<uint8_t>& out, bool* checksumOk) {
        if (bp.embedded) {
            // OpenZFS BP_EMBEDDED_TYPE_DATA == 0 (stored in bp.checksum = BPE_GET_ETYPE).
            if (bp.checksum != 0u) return false;
            if (bp.psize == 0 || bp.psize > kBpePayloadSize ||
                bp.lsize == 0 || bp.lsize > (32ull << 20)) {
                return false;
            }
            uint8_t payload[kBpePayloadSize]{};
            loadEmbeddedPayload(bp, payload);
            std::vector<uint8_t> raw(payload, payload + static_cast<size_t>(bp.psize));
            if (!decompressPayload(bp.compress, raw, bp.lsize, out)) {
                return false;
            }
            if (checksumOk) *checksumOk = true;
            return true;
        }
        if (bp.byteSwapped) return false;
        for (int d = 0; d < 3; ++d) {
            if (bp.dvaAsize[d] == 0) continue;
            std::vector<uint8_t> raw;
            if (!readRawDva(bp, d, raw, 0u)) continue;
            bool sumOk = true;
            if (bp.encrypted) {
                if (!cryptoKey_ || cryptoKey_->key.empty()) {
                    if (checksumOk) *checksumOk = false;
                    return false;
                }
                std::vector<uint8_t> plain;
                bool decOk = false;
                if (bp.type == 10u /* DMU_OT_DNODE */) {
                    // Prefer real OpenZFS partial-encryption + AAD over dnode headers/blkptrs;
                    // fall back to full-block AEAD when whole dnode block was bulk-encrypted.
                    decOk = zfsDecryptDnodeBlock(bp, *cryptoKey_, raw.data(), raw.size(), plain);
                    if (!decOk) {
                        decOk = zfsDecryptBlock(bp, *cryptoKey_, raw.data(), raw.size(), plain);
                    }
                } else {
                    decOk = zfsDecryptBlock(bp, *cryptoKey_, raw.data(), raw.size(), plain);
                }
                if (!decOk) {
                    const bool hasNextDva = (d + 1 < 3 && bp.dvaAsize[d + 1] != 0);
                    if (!hasNextDva) {
                        if (checksumOk) *checksumOk = false;
                        return false;
                    }
                    continue;
                }
                raw = std::move(plain);
            } else if (bp.checksum == kSumFletcher4 && bp.psize >= 8) {
                uint64_t sum[4];
                fletcher4(raw.data(), raw.size(), sum);
                sumOk = sum[0] == bp.cksum[0] && sum[1] == bp.cksum[1] &&
                        sum[2] == bp.cksum[2] && sum[3] == bp.cksum[3];
            } else if (bp.checksum == kSumSha256 && bp.psize >= 8) {
                uint8_t digest[32];
                crypto::sha256(raw.data(), raw.size(), digest);
                sumOk = true;
                for (int w = 0; w < 4 && sumOk; ++w) {
                    for (int b = 0; b < 8; ++b) {
                        if (digest[w * 8 + b] !=
                            static_cast<uint8_t>(bp.cksum[w] >> (b * 8))) {
                            sumOk = false;
                            break;
                        }
                    }
                }
            }
            if (!sumOk) {
                if (d == 2 || bp.dvaAsize[d + 1] == 0) {
                    if (checksumOk) *checksumOk = false;
                } else {
                    continue;
                }
            }
            if (!decompressPayload(bp.compress, raw, bp.lsize, out)) {
                if (bp.compress == kCompOff || bp.compress == kCompInherit || bp.compress == 0 ||
                    bp.compress == kCompEmpty || bp.compress == kCompLz4 || bp.compress == kCompLzjb ||
                    (bp.compress >= kCompGzip1 && bp.compress <= kCompGzip9) ||
                    bp.compress == kCompZle || bp.compress == kCompZstd) {
                    continue;
                }
                return false;
            }
            if (checksumOk) *checksumOk = sumOk;
            return true;
        }
        return false;
    }

    // Read [off, off+len) bytes of an object given its dnode, following the
    // indirect tree. Used for ZAP content and small metadata objects.
    bool readObjectData(const Dnode& dn, uint64_t off, uint64_t len,
                        std::vector<uint8_t>& out, std::vector<ZfsNode::Run>* runs = nullptr,
                        uint64_t fileBase = 0, bool* checksumBad = nullptr) {
        uint64_t dbsize = static_cast<uint64_t>(dn.datablkszsec) << 9;
        if (dbsize == 0 && dn.nlevels == 1 && dn.blkptrs[0].embedded) {
            dbsize = dn.blkptrs[0].lsize;
        }
        if (dbsize == 0) return false;
        const uint64_t indblksize = (dn.indblkshift >= 7 && dn.indblkshift <= 24)
                                        ? (1ULL << dn.indblkshift) : 0;
        const uint64_t bpsPerInd = indblksize / 128;
        if (dn.nlevels > 1 && bpsPerInd == 0) return false;
        out.resize(static_cast<size_t>(len));
        uint64_t done = 0;
        while (done < len) {
            const uint64_t pos = off + done;
            const uint64_t blkid = pos / dbsize;
            const uint64_t inBlock = pos % dbsize;
            uint64_t chunk = std::min<uint64_t>(dbsize - inBlock, len - done);
            Blkptr leaf;
            bool have = resolveBlockPtr(dn, blkid, indblksize, bpsPerInd, leaf, checksumBad);
            if (!have) return false;
            if (!leaf.embedded && leaf.dvaAsize[0] == 0 && leaf.dvaAsize[1] == 0 && leaf.dvaAsize[2] == 0) {
                std::memset(out.data() + done, 0, static_cast<size_t>(chunk));
            } else {
                std::vector<uint8_t> block;
                if (!readBlock(leaf, block, nullptr)) return false;
                if (leaf.embedded && block.size() < dbsize) {
                    block.resize(static_cast<size_t>(dbsize), 0);
                }
                if (inBlock + chunk > block.size()) {
                    if (inBlock >= block.size()) return false;
                    chunk = block.size() - inBlock;
                }
                std::memcpy(out.data() + done, block.data() + inBlock, static_cast<size_t>(chunk));
                if (runs && blkptrLevel(leaf) == 0 && !leaf.embedded && !blkptrIsGang(leaf)) {
                    for (int d = 0; d < 3; ++d) {
                        if (leaf.dvaAsize[d] == 0) continue;
                        const ZfsVdevSource* vd = findVdev(leaf.dvaVdev[d]);
                        if (!vd) continue;
                        ZfsNode::Run r;
                        r.vdevId = vd->vdevId;
                        r.physByte = vd->partStart + kDataStart + (leaf.dvaOffset[d] << 9);
                        r.physBytes = leaf.psize;
                        r.logicalBytes = leaf.lsize;
                        r.fileOffset = fileBase + blkid * dbsize;
                        r.codec = leaf.compress;
                        runs->push_back(r);
                        break;
                    }
                }
            }
            done += chunk;
        }
        return true;
    }

    // Resolve data block `blkid` to its leaf blkptr through the indirect tree.
    bool resolveBlockPtr(const Dnode& dn, uint64_t blkid, uint64_t indblksize,
                         uint64_t bpsPerInd, Blkptr& out, bool* checksumBad) {
        (void)indblksize;
        (void)checksumBad;
        if (dn.nlevels == 0) return false;
        if (dn.nlevels == 1) {
            if (blkid >= (dn.nblkptr == 0 ? 1 : dn.nblkptr) && blkid > dn.maxblkid) return false;
            unsigned nb = dn.nblkptr == 0 ? 1 : dn.nblkptr;
            if (blkid >= nb) {
                out = Blkptr{};
                return true;
            }
            out = dn.blkptrs[blkid];
            return true;
        }
        if (bpsPerInd == 0) return false;
        uint64_t levelBlkid = blkid;
        std::vector<uint64_t> idx(dn.nlevels);
        uint64_t divisor = 1;
        for (int lv = 1; lv < dn.nlevels; ++lv) {
            divisor = 1;
            for (int j = 1; j < lv; ++j) divisor *= bpsPerInd;
            idx[lv] = (levelBlkid / divisor) % bpsPerInd;
        }
        divisor = 1;
        for (int j = 1; j < dn.nlevels - 1; ++j) divisor *= bpsPerInd;
        const uint64_t rootCover = divisor * bpsPerInd;
        const uint64_t rootIdx = levelBlkid / rootCover;
        unsigned nb = dn.nblkptr == 0 ? 1 : dn.nblkptr;
        if (rootIdx >= nb) {
            out = Blkptr{};
            return true;
        }
        Blkptr cur = dn.blkptrs[rootIdx];
        for (int lv = dn.nlevels - 1; lv >= 1; --lv) {
            std::vector<uint8_t> ind;
            if (!readBlock(cur, ind, nullptr)) return false;
            if (blkptrLevel(cur) != static_cast<uint8_t>(lv)) return false;
            const uint64_t entryIdx = idx[lv];
            if (entryIdx * 128 + 128 > ind.size()) return false;
            decodeBlkptr(ind.data() + entryIdx * 128, cur);
            if (lv == 1) {
                out = cur;
                return true;
            }
        }
        return false;
    }

    bool readObjectDnode(const Dnode& metaDn, uint64_t obj, Dnode& out) {
        const uint64_t byteOff = obj * 512;
        std::vector<uint8_t> slot;
        if (!readObjectData(metaDn, byteOff, 512, slot)) return false;
        if (slot.size() < 512) return false;
        return parseDnode(slot.data(), out);
    }

private:
    DiskReader& reader_;
    uint64_t partStart_;
    std::vector<ZfsVdevSource> vdevs_;
    const ZfsCryptoKey* cryptoKey_ = nullptr;
};

// ---- ZAP enumeration -------------------------------------------------------

void enumerateMicroZap(const uint8_t* data, size_t len, std::vector<ZapEntry>& out) {
    if (len < 64) return;
    if (rdLe64(data) != kZbtMicro) return;
    for (size_t off = 64; off + 64 <= len; off += 64) {
        const uint64_t value = rdLe64(data + off);
        const char* name = reinterpret_cast<const char*>(data + off + 14);
        if (name[0] == '\0') continue;
        size_t nl = 0;
        while (nl < 50 && name[nl]) ++nl;
        ZapEntry e;
        e.name.assign(name, nl);
        e.value = value;
        e.intLen = 8;
        e.rawValue.assign(data + off, data + off + 8);
        out.push_back(std::move(e));
    }
}

void enumerateFatZap(ObjsetReader& osr, const Dnode& dn, std::vector<ZapEntry>& out) {
    const uint64_t bs = static_cast<uint64_t>(dn.datablkszsec) << 9;
    if (bs < 1024 || bs > (1u << 20)) return;
    const uint64_t blocks = dn.maxblkid + 1;
    std::set<std::string> seen;
    for (uint64_t b = 1; b < blocks; ++b) {
        std::vector<uint8_t> leaf;
        if (!osr.readObjectData(dn, b * bs, bs, leaf)) continue;
        if (leaf.size() < 128 || rdLe64(leaf.data()) != kZbtLeaf) continue;
        if (rdLe32(leaf.data() + 24) != kZapLeafMagic) continue;
        unsigned shift = 0;
        while ((1ULL << shift) < bs) ++shift;
        const size_t hashEntries = 1ULL << (shift - 5);
        const uint8_t* chunkBase = leaf.data() + 48 + hashEntries * 2;
        const size_t numChunks = (bs - hashEntries * 2) / 24 - 2;
        for (size_t ci = 0; ci < numChunks; ++ci) {
            const uint8_t* chunk = chunkBase + ci * 24;
            if (chunk[0] != 252) continue; // ZAP_CHUNK_ENTRY
            const uint8_t intlen = chunk[1];
            const uint16_t nameChunk = static_cast<uint16_t>(chunk[4] | (chunk[5] << 8));
            const uint16_t nameInts = static_cast<uint16_t>(chunk[6] | (chunk[7] << 8));
            const uint16_t valChunk = static_cast<uint16_t>(chunk[8] | (chunk[9] << 8));
            const uint16_t valInts = static_cast<uint16_t>(chunk[10] | (chunk[11] << 8));
            auto readArray = [&](uint16_t first, uint16_t ints, uint8_t iLen,
                                 std::vector<uint8_t>& bytes) {
                bytes.clear();
                uint16_t cur = first;
                size_t need = static_cast<size_t>(ints) * iLen;
                unsigned guard = 0;
                while (need > 0 && guard++ < numChunks + 1) {
                    if (cur >= numChunks) return false;
                    const uint8_t* ac = chunkBase + cur * 24;
                    if (ac[0] != 251) return false; // ZAP_CHUNK_ARRAY
                    for (size_t i = 0; i < 21 && need > 0; ++i, --need)
                        bytes.push_back(ac[3 + i]);
                    cur = static_cast<uint16_t>(ac[1] | (ac[2] << 8));
                }
                return need == 0;
            };
            std::vector<uint8_t> nameBytes, valBytes;
            if (!readArray(nameChunk, nameInts, 1, nameBytes)) continue;
            if (!readArray(valChunk, valInts, intlen, valBytes)) continue;
            if (nameBytes.empty() || nameBytes[0] == 0) continue;
            size_t nLen = 0;
            while (nLen < nameBytes.size() && nameBytes[nLen] != 0) ++nLen;
            std::string nm(reinterpret_cast<const char*>(nameBytes.data()), nLen);
            if (seen.count(nm)) continue;
            seen.insert(nm);
            ZapEntry e;
            e.name = std::move(nm);
            e.intLen = intlen;
            if (!valBytes.empty() && intlen == 8 && valBytes.size() >= 8)
                e.value = rdLe64(valBytes.data());
            else if (!valBytes.empty() && intlen == 2 && valBytes.size() >= 2)
                e.value = valBytes[0] | (static_cast<uint64_t>(valBytes[1]) << 8);
            else if (!valBytes.empty())
                e.value = valBytes[0];
            e.rawValue = std::move(valBytes);
            out.push_back(std::move(e));
        }
    }
}

void enumerateZap(ObjsetReader& osr, const Dnode& dn, std::vector<ZapEntry>& out) {
    std::vector<uint8_t> head;
    if (!osr.readObjectData(dn, 0, 64, head) || head.size() < 16) return;
    const uint64_t bt = rdLe64(head.data());
    if (bt == kZbtMicro) {
        uint64_t bs = static_cast<uint64_t>(dn.datablkszsec) << 9;
        if (bs == 0 && dn.nlevels == 1 && dn.blkptrs[0].embedded) {
            bs = dn.blkptrs[0].lsize;
        }
        if (bs < 64) return;
        std::vector<uint8_t> whole;
        if (osr.readObjectData(dn, 0, bs, whole))
            enumerateMicroZap(whole.data(), whole.size(), out);
    } else if (bt == kZbtHeader) {
        enumerateFatZap(osr, dn, out);
    }
}

// Extract a uint64 from a ZAP entry tolerating both little-endian (micro-ZAP / LE fat-ZAP)
// and big-endian (native OpenZFS fat-ZAP intlen==8) encodings.
uint64_t zapEntryU64(const ZapEntry& e, uint64_t maxExpected) {
    if (e.value <= maxExpected) return e.value;
    if (e.intLen == 8 && e.rawValue.size() >= 8) {
        const uint64_t be = rdBe64(e.rawValue.data());
        if (be <= maxExpected) return be;
    }
    return e.value;
}

// Read MOS dsl_crypto_key object referenced by a dsl_dir (via dsl_dir ZAP
// "com.datto:crypto_key_obj", dd_props_zapobj, or dsl_dir_phys_t offset 152).
bool readDslCryptoKey(ObjsetReader& osr, const Dnode& mosMeta,
                      const Dnode& dslDirDn, DslCryptoKeyInfo& out) {
    out = DslCryptoKeyInfo{};
    uint64_t cryptoObj = 0;

    // 1. Check dsl_dir's own ZAP blocks ("com.datto:crypto_key_obj").
    if (dslDirDn.datablkszsec != 0 && dslDirDn.indblkshift != 0) {
        std::vector<ZapEntry> dirZap;
        enumerateZap(osr, dslDirDn, dirZap);
        for (const auto& e : dirZap) {
            if (e.name == "com.datto:crypto_key_obj" || e.name == "crypto_key_obj") {
                cryptoObj = zapEntryU64(e, (1ULL << 48));
            }
        }
    }

    // 2. Check dd_props_zapobj (dsl_dir_phys_t offset 80) for crypto_key_obj, pbkdf2salt, pbkdf2iters.
    if (dslDirDn.bonuslen >= 88) {
        const uint64_t propsObj = rdLe64(dslDirDn.bonus + 80);
        if (propsObj != 0) {
            Dnode propsDn;
            if (osr.readObjectDnode(mosMeta, propsObj, propsDn)) {
                std::vector<ZapEntry> props;
                enumerateZap(osr, propsDn, props);
                for (const auto& e : props) {
                    if (cryptoObj == 0 &&
                        (e.name == "com.datto:crypto_key_obj" || e.name == "crypto_key_obj")) {
                        cryptoObj = zapEntryU64(e, (1ULL << 48));
                    } else if (e.name == "pbkdf2iters" || e.name == "DSL_CRYPTO_KEY_ITERS") {
                        out.iterations = zapEntryU64(e, 100000000ULL);
                    } else if (e.name == "pbkdf2salt" || e.name == "DSL_CRYPTO_KEY_SALT") {
                        if (e.rawValue.size() >= 8) {
                            std::memcpy(out.salt, e.rawValue.data(), 8);
                        } else {
                            wrLe64(out.salt, e.value);
                        }
                        out.hasSalt = true;
                    }
                }
            }
        }
    }

    // 3. Fallback: direct dd_crypto_obj field in dsl_dir_phys_t at offset 152 (dd_pad[0]).
    if (cryptoObj == 0 && dslDirDn.bonuslen >= 160) {
        cryptoObj = rdLe64(dslDirDn.bonus + 152);
    }

    if (cryptoObj == 0) return false;

    Dnode cryptoDn;
    if (!osr.readObjectDnode(mosMeta, cryptoObj, cryptoDn)) return false;
    std::vector<ZapEntry> entries;
    enumerateZap(osr, cryptoDn, entries);
    if (entries.empty()) return false;

    bool hasIv = false, hasMac = false, hasCrypt = false;
    for (const auto& e : entries) {
        if (e.name == "DSL_CRYPTO_KEY_CRYPT") {
            out.cryptSuite = zapEntryU64(e, 32ULL);
            hasCrypt = true;
        } else if (e.name == "DSL_CRYPTO_KEY_ITERS" || e.name == "pbkdf2iters") {
            out.iterations = zapEntryU64(e, 100000000ULL);
        } else if (e.name == "DSL_CRYPTO_KEY_SALT" || e.name == "pbkdf2salt") {
            if (e.rawValue.size() >= 8) {
                std::memcpy(out.salt, e.rawValue.data(), 8);
            } else {
                wrLe64(out.salt, e.value);
            }
            out.hasSalt = true;
        } else if (e.name == "DSL_CRYPTO_KEY_IV") {
            if (e.rawValue.size() >= 12) {
                std::memcpy(out.iv, e.rawValue.data(), 12);
                hasIv = true;
            }
        } else if (e.name == "DSL_CRYPTO_KEY_MAC") {
            if (e.rawValue.size() >= 16) {
                std::memcpy(out.mac, e.rawValue.data(), 16);
                hasMac = true;
            }
        } else if (e.name == "DSL_CRYPTO_KEY_MASTER_KEY" || e.name == "DSL_CRYPTO_KEY_MASTER_KEY_1") {
            out.wrappedMasterKey = e.rawValue;
        } else if (e.name == "DSL_CRYPTO_KEY_HMAC_KEY" || e.name == "DSL_CRYPTO_KEY_HMAC_KEY_1") {
            out.wrappedHmacKey = e.rawValue;
        }
    }

    const size_t expectedMasterLen = cryptSuiteKeyBytes(out.cryptSuite);
    if (!hasCrypt || expectedMasterLen == 0 || !hasIv || !hasMac ||
        out.wrappedMasterKey.size() != expectedMasterLen) {
        return false;
    }
    out.cryptoObj = cryptoObj;
    out.valid = true;
    return true;
}

// ---- Dynamic SA attribute extraction (SA_ATTRS -> REGISTRY & LAYOUTS) -------

enum class SaAttrRole : uint8_t {
    kOther = 0,
    kAtime,
    kMtime,
    kCtime,
    kCrtime,
    kGen,
    kMode,
    kSize,
    kParent,
    kLinks,
    kXattr,
    kRdev,
    kFlags,
    kUid,
    kGid,
    kSymlink,
    kDaclCount,
    kDaclAces,
    kDxattr,
    kPad,
    kZnodeAcl,
    kScanstamp,
    kProjid,
};

struct SaAttrDef {
    uint16_t attrId = 0;
    uint16_t fixedLength = 0; // 0 = variable-length (length stored in sa_hdr_phys_t::sa_lengths[])
    uint8_t byteSwap = 0;
    SaAttrRole role = SaAttrRole::kOther;
};

struct SaSchema {
    std::map<uint16_t, SaAttrDef> attrsById;
    std::map<uint64_t, std::vector<uint16_t>> layouts;
};

SaAttrRole saRoleFromName(const std::string& name) {
    if (name == "ZPL_ATIME") return SaAttrRole::kAtime;
    if (name == "ZPL_MTIME") return SaAttrRole::kMtime;
    if (name == "ZPL_CTIME") return SaAttrRole::kCtime;
    if (name == "ZPL_CRTIME") return SaAttrRole::kCrtime;
    if (name == "ZPL_GEN") return SaAttrRole::kGen;
    if (name == "ZPL_MODE") return SaAttrRole::kMode;
    if (name == "ZPL_SIZE") return SaAttrRole::kSize;
    if (name == "ZPL_PARENT") return SaAttrRole::kParent;
    if (name == "ZPL_LINKS") return SaAttrRole::kLinks;
    if (name == "ZPL_XATTR") return SaAttrRole::kXattr;
    if (name == "ZPL_RDEV") return SaAttrRole::kRdev;
    if (name == "ZPL_FLAGS") return SaAttrRole::kFlags;
    if (name == "ZPL_UID") return SaAttrRole::kUid;
    if (name == "ZPL_GID") return SaAttrRole::kGid;
    if (name == "ZPL_SYMLINK") return SaAttrRole::kSymlink;
    if (name == "ZPL_DACL_COUNT") return SaAttrRole::kDaclCount;
    if (name == "ZPL_DACL_ACES") return SaAttrRole::kDaclAces;
    if (name == "ZPL_DXATTR") return SaAttrRole::kDxattr;
    if (name == "ZPL_PAD") return SaAttrRole::kPad;
    if (name == "ZPL_ZNODE_ACL") return SaAttrRole::kZnodeAcl;
    if (name == "ZPL_SCANSTAMP") return SaAttrRole::kScanstamp;
    if (name == "ZPL_PROJID") return SaAttrRole::kProjid;
    return SaAttrRole::kOther;
}

void populateDefaultSaRegistry(SaSchema& schema) {
    // OpenZFS legacy ZPL attribute table fallback when SA REGISTRY ZAP is absent.
    const SaAttrDef defaults[] = {
        {0,  16, 0, SaAttrRole::kAtime},
        {1,  16, 0, SaAttrRole::kMtime},
        {2,  16, 0, SaAttrRole::kCtime},
        {3,  16, 0, SaAttrRole::kCrtime},
        {4,   8, 0, SaAttrRole::kGen},
        {5,   8, 0, SaAttrRole::kMode},
        {6,   8, 0, SaAttrRole::kSize},
        {7,   8, 0, SaAttrRole::kParent},
        {8,   8, 0, SaAttrRole::kLinks},
        {9,   8, 0, SaAttrRole::kXattr},
        {10,  8, 0, SaAttrRole::kRdev},
        {11,  8, 0, SaAttrRole::kFlags},
        {12,  8, 0, SaAttrRole::kUid},
        {13,  8, 0, SaAttrRole::kGid},
        {14, 32, 0, SaAttrRole::kPad},
        {15, 88, 0, SaAttrRole::kZnodeAcl},
        {16,  8, 0, SaAttrRole::kDaclCount},
        {17,  0, 0, SaAttrRole::kSymlink},
        {18, 32, 0, SaAttrRole::kScanstamp},
        {19,  0, 0, SaAttrRole::kDaclAces},
        {20,  0, 0, SaAttrRole::kDxattr},
        {21,  8, 0, SaAttrRole::kProjid},
    };
    for (const auto& d : defaults) {
        schema.attrsById[d.attrId] = d;
    }
}

bool parseDecimalLayoutId(const std::string& name, uint64_t& idOut) {
    if (name.empty() || name.size() > 6) return false;
    uint64_t v = 0;
    for (char c : name) {
        if (c < '0' || c > '9') return false;
        v = v * 10u + static_cast<uint64_t>(c - '0');
    }
    if (v > 1023u) return false;
    idOut = v;
    return true;
}

SaSchema loadSaSchema(ObjsetReader& osr, const Dnode& zplMeta,
                      uint64_t saAttrsObj, uint64_t directRegistryObj,
                      uint64_t directLayoutsObj) {
    SaSchema schema;
    uint64_t registryObj = directRegistryObj;
    uint64_t layoutsObj = directLayoutsObj;

    // 1. Real OpenZFS ZPL master node points "SA_ATTRS" -> SA master ZAP {"REGISTRY", "LAYOUTS"}.
    if (saAttrsObj != 0) {
        Dnode saMasterDn;
        if (osr.readObjectDnode(zplMeta, saAttrsObj, saMasterDn)) {
            std::vector<ZapEntry> saEntries;
            enumerateZap(osr, saMasterDn, saEntries);
            for (const auto& e : saEntries) {
                if (e.name == "REGISTRY") {
                    registryObj = zapEntryU64(e, (1ULL << 48));
                } else if (e.name == "LAYOUTS") {
                    layoutsObj = zapEntryU64(e, (1ULL << 48));
                }
            }
        }
    }

    // 2. Parse REGISTRY ZAP (OpenZFS sys/sa_impl.h):
    //    bits 0..15 = attrId, bits 16..23 = byteSwap, bits 24..39 = fixedLength (0 = variable).
    if (registryObj != 0) {
        Dnode regDn;
        if (osr.readObjectDnode(zplMeta, registryObj, regDn)) {
            std::vector<ZapEntry> regEntries;
            enumerateZap(osr, regDn, regEntries);
            auto validRegEnc = [](uint64_t enc) {
                return (enc >> 40) == 0 &&
                       (enc & 0xFFFFULL) < 4096ULL &&
                       ((enc >> 16) & 0xFFULL) < 64ULL &&
                       ((enc >> 24) & 0xFFFFULL) <= 512ULL;
            };
            size_t leValid = 0, beValid = 0;
            for (const auto& e : regEntries) {
                if (validRegEnc(e.value)) ++leValid;
                if (e.intLen == 8u && e.rawValue.size() >= 8u &&
                    validRegEnc(rdBe64(e.rawValue.data()))) {
                    ++beValid;
                }
            }
            const bool useBeReg = (beValid > leValid);
            for (const auto& e : regEntries) {
                const uint64_t enc = (useBeReg && e.intLen == 8u && e.rawValue.size() >= 8u)
                                         ? rdBe64(e.rawValue.data())
                                         : e.value;
                SaAttrDef def;
                def.attrId = static_cast<uint16_t>(enc & 0xFFFFULL);
                def.byteSwap = static_cast<uint8_t>((enc >> 16) & 0xFFULL);
                def.fixedLength = static_cast<uint16_t>((enc >> 24) & 0xFFFFULL);
                def.role = saRoleFromName(e.name);
                schema.attrsById[def.attrId] = def;
            }
        }
    }

    if (schema.attrsById.empty()) {
        populateDefaultSaRegistry(schema);
    }

    // 3. Parse LAYOUTS ZAP: decimal layout ID -> uint16_t[] attribute IDs (fat-ZAP intLen == 2).
    if (layoutsObj != 0) {
        Dnode layoutsDn;
        if (osr.readObjectDnode(zplMeta, layoutsObj, layoutsDn)) {
            std::vector<ZapEntry> layoutEntries;
            enumerateZap(osr, layoutsDn, layoutEntries);
            for (const auto& e : layoutEntries) {
                uint64_t layoutId = 0;
                if (!parseDecimalLayoutId(e.name, layoutId)) continue;
                if (e.intLen != 2u || e.rawValue.size() < 2u || (e.rawValue.size() % 2u) != 0) {
                    continue;
                }
                const size_t count = e.rawValue.size() / 2u;
                std::vector<uint16_t> leIds(count), beIds(count);
                size_t leHits = 0, beHits = 0;
                bool leHasLarge = false, beAllSmall = true;
                for (size_t i = 0; i < count; ++i) {
                    const uint8_t b0 = e.rawValue[i * 2u];
                    const uint8_t b1 = e.rawValue[i * 2u + 1u];
                    leIds[i] = static_cast<uint16_t>(b0 | (static_cast<uint16_t>(b1) << 8));
                    beIds[i] = static_cast<uint16_t>((static_cast<uint16_t>(b0) << 8) | b1);
                    if (schema.attrsById.count(leIds[i])) ++leHits;
                    if (schema.attrsById.count(beIds[i])) ++beHits;
                    if (leIds[i] >= 256u) leHasLarge = true;
                    if (beIds[i] >= 256u) beAllSmall = false;
                }
                const bool useBe = (beHits > leHits) ||
                                   (beHits == leHits && leHasLarge && beAllSmall);
                schema.layouts[layoutId] = useBe ? std::move(beIds) : std::move(leIds);
            }
        }
    }

    // Graceful fallback to legacy layout 0..15 when LAYOUTS ZAP is absent.
    if (schema.layouts.empty()) {
        std::vector<uint16_t> legacy;
        legacy.reserve(16u);
        for (uint16_t i = 0; i < 16u; ++i) legacy.push_back(i);
        for (uint64_t n = 0; n < 64u; ++n) schema.layouts[n] = legacy;
    }

    return schema;
}

struct SaAttrs {
    bool valid = false;
    uint64_t size = 0;
    uint64_t mode = 0;
    uint64_t links = 0;
    uint64_t parent = 0;
    int64_t mtimeSec = 0;
    int64_t crtimeSec = 0;
};

SaAttrs parseSaBonus(const uint8_t* bonus, size_t len, const SaSchema& schema) {
    SaAttrs out;
    if (!bonus || len < 8u) return out;
    // OpenZFS sa_hdr_phys_t: sa_magic == 0x2F505A (lower 24 bits),
    // sa_layout_info bits 0..9 = layoutId, bits 10..15 = hdrSize / 8,
    // followed at byte offset 6 by uint16_t sa_lengths[] for variable-length attrs.
    if ((rdLe32(bonus) & 0x00FFFFFFu) != kSaMagic) return out;
    const uint16_t info = static_cast<uint16_t>(bonus[4] | (bonus[5] << 8));
    const uint32_t layout = info & 0x3FFu;
    const size_t hdrBytes = static_cast<size_t>((info >> 10) & 0x3Fu) << 3;
    if (hdrBytes < 8u || hdrBytes > len) return out;
    auto it = schema.layouts.find(layout);
    if (it == schema.layouts.end()) return out;

    size_t pos = hdrBytes;
    size_t varIdx = 0;
    for (uint16_t attrId : it->second) {
        auto ait = schema.attrsById.find(attrId);
        if (ait == schema.attrsById.end()) return out;
        const SaAttrDef& def = ait->second;
        uint16_t sz = def.fixedLength;
        if (sz == 0) {
            const size_t lenOff = 6u + varIdx * 2u;
            if (lenOff + 2u > hdrBytes || lenOff + 2u > len) return out;
            sz = static_cast<uint16_t>(bonus[lenOff] | (bonus[lenOff + 1u] << 8));
            ++varIdx;
        }
        if (pos + sz > len) return out;
        switch (def.role) {
        case SaAttrRole::kMtime:
            if (sz >= 8u) out.mtimeSec = static_cast<int64_t>(rdLe64(bonus + pos));
            break;
        case SaAttrRole::kCrtime:
            if (sz >= 8u) out.crtimeSec = static_cast<int64_t>(rdLe64(bonus + pos));
            break;
        case SaAttrRole::kMode:
            if (sz >= 8u) out.mode = rdLe64(bonus + pos);
            break;
        case SaAttrRole::kSize:
            if (sz >= 8u) out.size = rdLe64(bonus + pos);
            break;
        case SaAttrRole::kParent:
            if (sz >= 8u) out.parent = rdLe64(bonus + pos);
            break;
        case SaAttrRole::kLinks:
            if (sz >= 8u) out.links = rdLe64(bonus + pos);
            break;
        default:
            break;
        }
        pos += sz;
    }
    out.valid = true;
    return out;
}

} // namespace

// ---- Pure-C++ SHA-512, HMAC-SHA512, HKDF-SHA512 (RFC 5869) -----------------

bool sha512(const uint8_t* data, size_t len, uint8_t digestOut[64]) {
    if (!digestOut || (!data && len > 0)) return false;
    Sha512State st;
    st.update(data, len);
    st.finish(digestOut);
    return true;
}

bool hmacSha512(const uint8_t* key, size_t keyLen,
                const uint8_t* msg, size_t msgLen, uint8_t macOut[64]) {
    if (!macOut || (!key && keyLen > 0) || (!msg && msgLen > 0)) return false;
    constexpr size_t kBlock = 128u;
    uint8_t kPad[kBlock]{};
    if (keyLen > kBlock) {
        sha512(key, keyLen, kPad);
    } else if (keyLen > 0) {
        std::memcpy(kPad, key, keyLen);
    }

    uint8_t iPad[kBlock]{};
    uint8_t oPad[kBlock]{};
    for (size_t i = 0; i < kBlock; ++i) {
        iPad[i] = static_cast<uint8_t>(kPad[i] ^ 0x36u);
        oPad[i] = static_cast<uint8_t>(kPad[i] ^ 0x5Cu);
    }
    scrubMem(kPad, sizeof(kPad));

    uint8_t inner[64]{};
    {
        Sha512State st;
        st.update(iPad, kBlock);
        st.update(msg, msgLen);
        st.finish(inner);
    }
    {
        Sha512State st;
        st.update(oPad, kBlock);
        st.update(inner, sizeof(inner));
        st.finish(macOut);
    }
    scrubMem(iPad, sizeof(iPad));
    scrubMem(oPad, sizeof(oPad));
    scrubMem(inner, sizeof(inner));
    return true;
}

bool hkdfSha512(const uint8_t* ikm, size_t ikmLen,
                const uint8_t* salt, size_t saltLen,
                const uint8_t* info, size_t infoLen,
                uint8_t* okmOut, size_t okmLen) {
    if (!ikm || ikmLen == 0 || !okmOut || okmLen == 0 || okmLen > 255u * 64u) return false;
    if (!salt && saltLen > 0) return false;
    if (!info && infoLen > 0) return false;

    // RFC 5869 §2.2 HKDF-Extract: PRK = HMAC-SHA512(salt, IKM)
    uint8_t zeroSalt[64]{};
    const uint8_t* actualSalt = (salt && saltLen > 0) ? salt : zeroSalt;
    const size_t actualSaltLen = (salt && saltLen > 0) ? saltLen : sizeof(zeroSalt);
    uint8_t prk[64]{};
    if (!hmacSha512(actualSalt, actualSaltLen, ikm, ikmLen, prk)) return false;

    // RFC 5869 §2.3 HKDF-Expand
    uint8_t tPrev[64]{};
    size_t tPrevLen = 0;
    size_t produced = 0;
    uint8_t counter = 1u;
    std::vector<uint8_t> stepBuf;
    stepBuf.reserve(64u + infoLen + 1u);

    while (produced < okmLen) {
        stepBuf.clear();
        if (tPrevLen > 0) stepBuf.insert(stepBuf.end(), tPrev, tPrev + tPrevLen);
        if (infoLen > 0) stepBuf.insert(stepBuf.end(), info, info + infoLen);
        stepBuf.push_back(counter++);
        if (!hmacSha512(prk, sizeof(prk), stepBuf.data(), stepBuf.size(), tPrev)) {
            scrubMem(prk, sizeof(prk));
            scrubMem(tPrev, sizeof(tPrev));
            scrubVec(stepBuf);
            return false;
        }
        tPrevLen = 64u;
        const size_t copyN = std::min<size_t>(64u, okmLen - produced);
        std::memcpy(okmOut + produced, tPrev, copyN);
        produced += copyN;
    }

    scrubMem(prk, sizeof(prk));
    scrubMem(tPrev, sizeof(tPrev));
    scrubVec(stepBuf);
    return true;
}

// ---- OpenZFS key derivation, dsl_crypto_key unwrap & block AEAD ------------

bool deriveZfsPassphraseKey(const std::string& passphrase, const uint8_t salt[8],
                            uint32_t iterations, size_t keyBytes,
                            std::vector<uint8_t>& keyOut) {
    scrubVec(keyOut);
    if (passphrase.empty() || !salt || iterations == 0 ||
        (keyBytes != 16u && keyBytes != 24u && keyBytes != 32u)) {
        return false;
    }
    keyOut.assign(keyBytes, 0);
    const int rc = mbedtls_pkcs5_pbkdf2_hmac_ext(
        MBEDTLS_MD_SHA256,
        reinterpret_cast<const unsigned char*>(passphrase.data()), passphrase.size(),
        salt, 8, iterations, static_cast<uint32_t>(keyBytes), keyOut.data());
    if (rc != 0) {
        scrubVec(keyOut);
        return false;
    }
    return true;
}

bool unwrapDslCryptoKey(const DslCryptoKeyInfo& dslKey, const std::string& secret,
                        ZfsCryptoKey& keyOut) {
    keyOut.scrub();
    if (!dslKey.valid || secret.empty()) return false;
    const size_t masterLen = cryptSuiteKeyBytes(dslKey.cryptSuite);
    if (masterLen == 0 || dslKey.wrappedMasterKey.size() != masterLen) return false;
    if (!dslKey.wrappedHmacKey.empty() && dslKey.wrappedHmacKey.size() != 64u) return false;

    const bool useCcm = cryptSuiteIsCcm(dslKey.cryptSuite);
    std::string s = secret;
    if (s.size() > 4 && (s.compare(0, 4, "ccm:") == 0 || s.compare(0, 4, "CCM:") == 0 ||
                         s.compare(0, 4, "gcm:") == 0 || s.compare(0, 4, "GCM:") == 0)) {
        s.erase(0, 4);
    }
    uint32_t iters = static_cast<uint32_t>(
        dslKey.iterations > 0 ? std::min<uint64_t>(dslKey.iterations, 10000000ull) : 350000ull);
    if (s.compare(0, 6, "iters=") == 0) {
        const size_t colon = s.find(':');
        if (colon != std::string::npos && colon > 6) {
            uint32_t parsed = 0;
            bool ok = true;
            for (size_t i = 6; i < colon; ++i) {
                if (s[i] < '0' || s[i] > '9') { ok = false; break; }
                parsed = parsed * 10u + static_cast<uint32_t>(s[i] - '0');
            }
            if (ok && parsed >= 1u && parsed <= 10000000u) {
                iters = parsed;
                s.erase(0, colon + 1);
            }
        }
    }

    std::vector<uint8_t> wrappingKey;
    if (!parseHexBytes(s, wrappingKey)) {
        if (!deriveZfsPassphraseKey(s, dslKey.salt, iters, 32u, wrappingKey)) {
            return false;
        }
    }

    std::vector<uint8_t> cipher;
    cipher.reserve(dslKey.wrappedMasterKey.size() + dslKey.wrappedHmacKey.size());
    cipher.insert(cipher.end(), dslKey.wrappedMasterKey.begin(), dslKey.wrappedMasterKey.end());
    cipher.insert(cipher.end(), dslKey.wrappedHmacKey.begin(), dslKey.wrappedHmacKey.end());

    std::vector<uint8_t> plain(cipher.size(), 0);
    int rc = -1;
    if (useCcm) {
        mbedtls_ccm_context ccm;
        mbedtls_ccm_init(&ccm);
        if (mbedtls_ccm_setkey(&ccm, MBEDTLS_CIPHER_ID_AES, wrappingKey.data(),
                               static_cast<unsigned int>(wrappingKey.size() * 8u)) == 0) {
            rc = mbedtls_ccm_auth_decrypt(&ccm, cipher.size(), dslKey.iv, 12,
                                          nullptr, 0, cipher.data(), plain.data(),
                                          dslKey.mac, 16);
        }
        mbedtls_ccm_free(&ccm);
    } else {
        mbedtls_gcm_context gcm;
        mbedtls_gcm_init(&gcm);
        if (mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, wrappingKey.data(),
                               static_cast<unsigned int>(wrappingKey.size() * 8u)) == 0) {
            rc = mbedtls_gcm_auth_decrypt(&gcm, cipher.size(), dslKey.iv, 12,
                                          nullptr, 0, dslKey.mac, 16,
                                          cipher.data(), plain.data());
        }
        mbedtls_gcm_free(&gcm);
    }
    scrubVec(wrappingKey);

    if (rc != 0) {
        scrubVec(plain);
        return false;
    }

    keyOut.key.assign(plain.begin(), plain.begin() + static_cast<std::ptrdiff_t>(masterLen));
    if (plain.size() > masterLen) {
        keyOut.hmacKey.assign(plain.begin() + static_cast<std::ptrdiff_t>(masterLen), plain.end());
    }
    keyOut.useCcm = useCcm;
    keyOut.derivePerBlockKey = true;
    scrubVec(plain);
    return true;
}

bool zfsDecryptBlock(const Blkptr& bp, const ZfsCryptoKey& key,
                     const uint8_t* cipher, size_t cipherLen,
                     std::vector<uint8_t>& plainOut,
                     const uint8_t* aad, size_t aadLen) {
    plainOut.clear();
    if ((!cipher && cipherLen > 0) || (cipherLen == 0 && aadLen == 0)) return false;

    std::vector<uint8_t> blockKey;
    if (!deriveBlockKey(bp, key, blockKey)) return false;

    plainOut.assign(cipherLen, 0);
    int rc = -1;
    if (key.useCcm) {
        mbedtls_ccm_context ccm;
        mbedtls_ccm_init(&ccm);
        if (mbedtls_ccm_setkey(&ccm, MBEDTLS_CIPHER_ID_AES, blockKey.data(),
                               static_cast<unsigned int>(blockKey.size() * 8u)) == 0) {
            rc = mbedtls_ccm_auth_decrypt(&ccm, cipherLen, bp.cryptIv, 12,
                                          aad, aadLen,
                                          cipherLen ? cipher : nullptr,
                                          cipherLen ? plainOut.data() : nullptr,
                                          bp.cryptMac, 16);
        }
        mbedtls_ccm_free(&ccm);
    } else {
        mbedtls_gcm_context gcm;
        mbedtls_gcm_init(&gcm);
        if (mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, blockKey.data(),
                               static_cast<unsigned int>(blockKey.size() * 8u)) == 0) {
            rc = mbedtls_gcm_auth_decrypt(&gcm, cipherLen, bp.cryptIv, 12,
                                          aad, aadLen,
                                          bp.cryptMac, 16,
                                          cipherLen ? cipher : nullptr,
                                          cipherLen ? plainOut.data() : nullptr);
        }
        mbedtls_gcm_free(&gcm);
    }
    scrubVec(blockKey);

    if (rc != 0) {
        scrubVec(plainOut);
        return false;
    }
    return true;
}

bool zfsEncryptDnodeBlock(const Blkptr& bp, const ZfsCryptoKey& key,
                          const uint8_t* plainBlock, size_t blockLen,
                          std::vector<uint8_t>& cipherOut, uint8_t macOut[16]) {
    cipherOut.clear();
    if (!plainBlock || !macOut || blockLen == 0 || (blockLen % 512u) != 0) return false;

    std::vector<uint8_t> aad, cryptPlain;
    std::vector<DnodeSlice> slices;
    if (!partitionDnodeBlock(plainBlock, blockLen, aad, cryptPlain, slices)) return false;

    std::vector<uint8_t> blockKey;
    if (!deriveBlockKey(bp, key, blockKey)) return false;

    std::vector<uint8_t> cryptCipher(cryptPlain.size(), 0);
    int rc = -1;
    if (key.useCcm) {
        mbedtls_ccm_context ccm;
        mbedtls_ccm_init(&ccm);
        if (mbedtls_ccm_setkey(&ccm, MBEDTLS_CIPHER_ID_AES, blockKey.data(),
                               static_cast<unsigned int>(blockKey.size() * 8u)) == 0) {
            rc = mbedtls_ccm_encrypt_and_tag(&ccm, cryptPlain.size(), bp.cryptIv, 12,
                                             aad.empty() ? nullptr : aad.data(), aad.size(),
                                             cryptPlain.empty() ? nullptr : cryptPlain.data(),
                                             cryptCipher.empty() ? nullptr : cryptCipher.data(),
                                             macOut, 16);
        }
        mbedtls_ccm_free(&ccm);
    } else {
        mbedtls_gcm_context gcm;
        mbedtls_gcm_init(&gcm);
        if (mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, blockKey.data(),
                               static_cast<unsigned int>(blockKey.size() * 8u)) == 0) {
            rc = mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, cryptPlain.size(),
                                           bp.cryptIv, 12,
                                           aad.empty() ? nullptr : aad.data(), aad.size(),
                                           cryptPlain.empty() ? nullptr : cryptPlain.data(),
                                           cryptCipher.empty() ? nullptr : cryptCipher.data(),
                                           16, macOut);
        }
        mbedtls_gcm_free(&gcm);
    }
    scrubVec(blockKey);
    scrubVec(cryptPlain);
    if (rc != 0) return false;

    cipherOut.assign(plainBlock, plainBlock + blockLen);
    size_t cPos = 0;
    for (const auto& sl : slices) {
        std::memcpy(cipherOut.data() + sl.offset, cryptCipher.data() + cPos, sl.length);
        cPos += sl.length;
    }
    return true;
}

bool zfsDecryptDnodeBlock(const Blkptr& bp, const ZfsCryptoKey& key,
                          const uint8_t* rawBlock, size_t blockLen,
                          std::vector<uint8_t>& plainOut) {
    plainOut.clear();
    if (!rawBlock || blockLen == 0 || (blockLen % 512u) != 0) return false;

    std::vector<uint8_t> aad, cryptCipher;
    std::vector<DnodeSlice> slices;
    if (!partitionDnodeBlock(rawBlock, blockLen, aad, cryptCipher, slices)) return false;

    std::vector<uint8_t> cryptPlain;
    if (!zfsDecryptBlock(bp, key,
                         cryptCipher.empty() ? nullptr : cryptCipher.data(), cryptCipher.size(),
                         cryptPlain,
                         aad.empty() ? nullptr : aad.data(), aad.size())) {
        return false;
    }

    plainOut.assign(rawBlock, rawBlock + blockLen);
    size_t cPos = 0;
    for (const auto& sl : slices) {
        std::memcpy(plainOut.data() + sl.offset, cryptPlain.data() + cPos, sl.length);
        cPos += sl.length;
    }
    scrubVec(cryptPlain);
    return true;
}

// ---- ZfsDecryptedVolume (streaming on-demand encrypted file view) ----------

ZfsDecryptedVolume::ZfsDecryptedVolume(std::vector<ZfsVdevSource> vdevs,
                                       ZfsCryptoKey key,
                                       std::vector<BlockMapEntry> blocks,
                                       uint64_t fileSize)
    : vdevs_(std::move(vdevs)), key_(std::move(key)),
      blocks_(std::move(blocks)), fileSize_(fileSize) {}

ZfsDecryptedVolume::~ZfsDecryptedVolume() {
    key_.scrub();
}

std::vector<uint8_t> ZfsDecryptedVolume::read(size_t offset, size_t length) const {
    if (length == 0 || offset >= fileSize_ || vdevs_.empty()) return {};
    const size_t avail = static_cast<size_t>(std::min<uint64_t>(length, fileSize_ - offset));
    std::vector<uint8_t> out(avail, 0);
    ObjsetReader osr(vdevs_, &key_);

    const uint64_t reqStart = offset;
    const uint64_t reqEnd = reqStart + avail;
    for (const auto& entry : blocks_) {
        const uint64_t blkStart = entry.fileOffset;
        const uint64_t blkEnd = blkStart + entry.bp.lsize;
        if (blkEnd <= reqStart || blkStart >= reqEnd) continue;
        std::vector<uint8_t> plainBlk;
        bool ok = true;
        if (!osr.readBlock(entry.bp, plainBlk, &ok) || !ok) {
            return {};
        }
        const uint64_t lo = std::max<uint64_t>(reqStart, blkStart);
        const uint64_t hi = std::min<uint64_t>(reqEnd, blkStart + plainBlk.size());
        if (hi > lo) {
            std::memcpy(out.data() + static_cast<size_t>(lo - reqStart),
                        plainBlk.data() + static_cast<size_t>(lo - blkStart),
                        static_cast<size_t>(hi - lo));
        }
        scrubVec(plainBlk);
    }
    return out;
}

// ---- top-level recursive dataset, snapshot & TXG history walk --------------

namespace {

constexpr unsigned kMaxDatasetDepth = 32u;

struct WalkDetailedResult {
    ZfsWalkResult walk;
    std::vector<std::string> nodeDatasets;
};

struct HistNodeKey {
    std::string datasetName;
    uint64_t objectId = 0;
    uint64_t size = 0;
    int64_t mtimeSec = 0;

    bool operator<(const HistNodeKey& o) const {
        if (datasetName != o.datasetName) return datasetName < o.datasetName;
        if (objectId != o.objectId) return objectId < o.objectId;
        if (size != o.size) return size < o.size;
        return mtimeSec < o.mtimeSec;
    }
};

// Decode ds_bp from dsl_dataset_phys_t bonus:
// Real OpenZFS sys/dsl_dataset.h stores ds_bp at bonus + 128 (after ds_flags @ 120);
// legacy synthetic fixtures place ds_bp at bonus + 120.
bool decodeDatasetBp(const Dnode& dsDn, Blkptr& outBp) {
    if (dsDn.bonuslen < 120u + 128u) return false;
    if (dsDn.bonuslen >= 128u + 128u) {
        Blkptr bp128;
        decodeBlkptr(dsDn.bonus + 128u, bp128);
        const bool hasBacking128 = bp128.embedded ||
                                   bp128.dvaAsize[0] != 0 ||
                                   bp128.dvaAsize[1] != 0 ||
                                   bp128.dvaAsize[2] != 0;
        if (bp128.type == 11u /* DMU_OT_OBJSET */ && hasBacking128) {
            outBp = bp128;
            return true;
        }
    }
    Blkptr bp120;
    decodeBlkptr(dsDn.bonus + 120u, bp120);
    const bool hasBacking120 = bp120.embedded ||
                               bp120.dvaAsize[0] != 0 ||
                               bp120.dvaAsize[1] != 0 ||
                               bp120.dvaAsize[2] != 0;
    if (!hasBacking120) return false;
    outBp = bp120;
    return true;
}

bool readSnapnamesEntries(ObjsetReader& osr, const Dnode& mosMeta,
                          uint64_t dsObjId, uint64_t zapObj,
                          std::vector<std::pair<std::string, uint64_t>>& out) {
    out.clear();
    if (zapObj == 0 || zapObj == dsObjId) return false;
    Dnode snapZapDn;
    if (!osr.readObjectDnode(mosMeta, zapObj, snapZapDn)) return false;
    // Reject obvious non-snapmap MOS objects (object dir=1, dsl_dir=12, dsl_dataset=16).
    if (snapZapDn.type == 0 || snapZapDn.type == 1 || snapZapDn.type == 12 || snapZapDn.type == 16) {
        return false;
    }
    std::vector<ZapEntry> entries;
    enumerateZap(osr, snapZapDn, entries);
    if (entries.empty()) return false;
    for (const auto& e : entries) {
        if (e.name.empty() || e.name == "." || e.name == "..") continue;
        const uint64_t snapDsObj = zapEntryU64(e, (1ULL << 48));
        if (snapDsObj == 0 || snapDsObj == dsObjId || snapDsObj == zapObj) continue;
        Dnode snapDsDn;
        if (!osr.readObjectDnode(mosMeta, snapDsObj, snapDsDn)) continue;
        if (snapDsDn.type != 16u /* DMU_OT_DSL_DATASET */) continue;
        out.push_back({e.name, snapDsObj});
    }
    return !out.empty();
}

bool walkZplObjset(ObjsetReader& osr, const Blkptr& zplbp,
                   const std::string& pathPrefix, const std::string& datasetName,
                   std::vector<ZfsNode>& nodesOut, std::vector<std::string>& nodeDatasetsOut,
                   std::string& errOut) {
    std::vector<uint8_t> zplBlock;
    if (!osr.readBlock(zplbp, zplBlock, nullptr) || zplBlock.size() < 512u) {
        errOut = "ZPL objset unreadable";
        return false;
    }
    Dnode zplMeta;
    if (!parseDnode(zplBlock.data(), zplMeta)) {
        errOut = "ZPL meta dnode corrupt";
        return false;
    }

    // Master node ZAP (object 1): ROOT + optional SA_ATTRS / REGISTRY / LAYOUTS.
    Dnode masterDn;
    if (!osr.readObjectDnode(zplMeta, 1, masterDn)) {
        errOut = "master node unreadable";
        return false;
    }
    std::vector<ZapEntry> masterEntries;
    enumerateZap(osr, masterDn, masterEntries);
    uint64_t rootObj = 0, saAttrsObj = 0, registryObj = 0, layoutsObj = 0;
    for (const auto& e : masterEntries) {
        if (e.name == "ROOT") rootObj = zapEntryU64(e, (1ULL << 48));
        else if (e.name == "SA_ATTRS") saAttrsObj = zapEntryU64(e, (1ULL << 48));
        else if (e.name == "REGISTRY") registryObj = zapEntryU64(e, (1ULL << 48));
        else if (e.name == "LAYOUTS") layoutsObj = zapEntryU64(e, (1ULL << 48));
    }
    if (rootObj == 0) {
        errOut = "no ROOT in master node";
        return false;
    }

    const SaSchema saSchema = loadSaSchema(osr, zplMeta, saAttrsObj, registryObj, layoutsObj);

    struct Frame {
        uint64_t obj;
        std::string path;
        uint64_t parentObj;
    };
    std::vector<Frame> stack;
    stack.push_back({rootObj, pathPrefix, 0});
    std::set<uint64_t> visited;
    size_t dirCount = 0;
    while (!stack.empty() && dirCount < 200000u) {
        Frame fr = stack.back();
        stack.pop_back();
        if (!visited.insert(fr.obj).second) continue;
        Dnode dn;
        if (!osr.readObjectDnode(zplMeta, fr.obj, dn)) continue;
        if (dn.type != 20u /* DMU_OT_DIRECTORY_CONTENTS */) continue;
        ++dirCount;
        std::vector<ZapEntry> entries;
        enumerateZap(osr, dn, entries);
        for (const auto& e : entries) {
            if (e.name.empty() || e.name == "." || e.name == "..") continue;
            // Real OpenZFS ZPL directory entries pack DT_* type into bits 60..63
            // and the child object ID into bits 0..47 (ZFS_DIRENT_OBJ).
            const uint64_t childObj = e.value & 0x0000FFFFFFFFFFFFULL;
            if (childObj == 0) continue;
            Dnode child;
            if (!osr.readObjectDnode(zplMeta, childObj, child)) continue;
            const SaAttrs sa = parseSaBonus(child.bonus, child.bonuslen, saSchema);
            ZfsNode node;
            node.objectId = childObj;
            node.parentObject = fr.obj;
            node.name = e.name;
            node.path = fr.path.empty() ? ("/" + e.name) : (fr.path + "/" + e.name);
            if (sa.valid) {
                node.size = sa.size;
                node.mode = sa.mode;
                node.links = sa.links;
                node.parentObject = sa.parent ? sa.parent : fr.obj;
                node.mtimeSec = sa.mtimeSec;
                node.crtimeSec = sa.crtimeSec;
            }
            const bool childIsDir = (child.type == 20u);
            node.isDir = childIsDir;
            if (!childIsDir && child.type == 19u /* DMU_OT_PLAIN_FILE_CONTENTS */) {
                uint64_t dbsize = static_cast<uint64_t>(child.datablkszsec) << 9;
                if (dbsize == 0 && child.nlevels == 1 && child.blkptrs[0].embedded) {
                    dbsize = child.blkptrs[0].lsize;
                }
                const uint64_t nblocks = dbsize ? (node.size + dbsize - 1u) / dbsize : 0;
                const uint64_t indblksize = (child.indblkshift >= 7 && child.indblkshift <= 24)
                                                ? (1ULL << child.indblkshift) : 0;
                const uint64_t bpsPerInd = indblksize / 128u;
                bool anyEncrypted = false;
                bool anyEmbedded = false;
                bool anyGang = false;
                std::vector<std::pair<uint64_t, Blkptr>> allBlocks;
                for (uint64_t b = 0; b < nblocks && b < (1ull << 22); ++b) {
                    Blkptr leaf;
                    if (!osr.resolveBlockPtr(child, b, indblksize, bpsPerInd, leaf, nullptr)) break;
                    if (!leaf.embedded &&
                        leaf.dvaAsize[0] == 0 && leaf.dvaAsize[1] == 0 && leaf.dvaAsize[2] == 0) {
                        continue;
                    }
                    const bool codecKnown =
                        leaf.compress == 0 || leaf.compress == kCompOff ||
                        leaf.compress == kCompInherit || leaf.compress == kCompEmpty ||
                        leaf.compress == kCompLz4 || leaf.compress == kCompLzjb ||
                        leaf.compress == kCompZle || leaf.compress == kCompZstd ||
                        (leaf.compress >= kCompGzip1 && leaf.compress <= kCompGzip9);
                    if (!codecKnown) {
                        node.unsupportedCodec = true;
                        continue;
                    }
                    const bool isGang = !leaf.embedded && blkptrIsGang(leaf);
                    if (leaf.encrypted) anyEncrypted = true;
                    if (leaf.embedded) anyEmbedded = true;
                    if (isGang) anyGang = true;
                    if (node.size <= kMaxResidentDecryptedBytes) {
                        allBlocks.push_back({b * dbsize, leaf});
                    }
                    if (leaf.embedded) {
                        // Embedded blocks have no external DVA offset; plaintext goes into residentData.
                        continue;
                    }
                    if (isGang) {
                        if (!leaf.encrypted &&
                            (leaf.compress == 0 || leaf.compress == kCompOff || leaf.compress == kCompInherit)) {
                            uint64_t cursor = b * dbsize;
                            osr.collectGangLeafRuns(leaf, cursor, node.runs, 0u);
                        }
                        continue;
                    }
                    for (int d = 0; d < 3; ++d) {
                        if (leaf.dvaAsize[d] == 0) continue;
                        const ZfsVdevSource* vd = osr.findVdev(leaf.dvaVdev[d]);
                        if (!vd) continue;
                        ZfsNode::Run r;
                        r.vdevId = vd->vdevId;
                        r.physByte = vd->partStart + kDataStart + (leaf.dvaOffset[d] << 9);
                        r.physBytes = leaf.psize;
                        r.logicalBytes = leaf.lsize;
                        r.fileOffset = b * dbsize;
                        r.codec = leaf.compress == 0 ? kCompOff : leaf.compress;
                        node.runs.push_back(r);
                        break;
                    }
                }
                node.encrypted = anyEncrypted;
                const bool needResidentBuild = (anyEncrypted || anyEmbedded || anyGang) &&
                                               node.size > 0 &&
                                               node.size <= kMaxResidentDecryptedBytes;
                if (needResidentBuild) {
                    // Reconstruct plaintext into residentData for encrypted (fail-closed on MAC
                    // mismatch), BP_IS_EMBEDDED inline, and BP_IS_GANG multi-child files.
                    std::vector<uint8_t> plain(static_cast<size_t>(node.size), 0);
                    bool allOk = true;
                    for (const auto& eb : allBlocks) {
                        std::vector<uint8_t> blkPlain;
                        bool blkOk = true;
                        const bool readOk = osr.readBlock(eb.second, blkPlain, &blkOk);
                        if (!readOk) {
                            allOk = false;
                            break;
                        }
                        if (!blkOk) {
                            if (anyEncrypted) {
                                allOk = false;
                                break;
                            }
                            node.checksumBad = true;
                        }
                        if (eb.first < plain.size()) {
                            const size_t copyN = static_cast<size_t>(
                                std::min<uint64_t>(blkPlain.size(), plain.size() - eb.first));
                            std::memcpy(plain.data() + eb.first, blkPlain.data(), copyN);
                        }
                        if (anyEncrypted) scrubVec(blkPlain);
                    }
                    if (allOk) {
                        node.decryptedData = std::move(plain);
                    } else {
                        scrubVec(plain);
                        node.checksumBad = true;
                    }
                } else if (!node.runs.empty()) {
                    Blkptr first;
                    if (osr.resolveBlockPtr(child, 0, indblksize, bpsPerInd, first, nullptr)) {
                        std::vector<uint8_t> probe;
                        bool sumOk = true;
                        const bool readOk = osr.readBlock(first, probe, &sumOk);
                        if ((anyEncrypted && !readOk) || (readOk && !sumOk))
                            node.checksumBad = true;
                    }
                }
                nodesOut.push_back(std::move(node));
                nodeDatasetsOut.push_back(datasetName);
            } else if (childIsDir) {
                stack.push_back({childObj, node.path, childObj});
            }
        }
    }
    return true;
}

void walkDslDatasetSnapshots(ObjsetReader& osr, const Dnode& mosMeta,
                             const Dnode& dsDn, uint64_t dsObjId,
                             const std::string& datasetPath,
                             std::set<uint64_t>& visitedDatasets,
                             std::vector<ZfsNode>& nodesOut,
                             std::vector<std::string>& nodeDatasetsOut) {
    std::vector<std::pair<std::string, uint64_t>> snaps;
    // Real OpenZFS dsl_dataset_phys_t places ds_snapnames_zapobj at bonus + 32;
    // fall back to bonus + 40 with strict ZAP + DMU_OT_DSL_DATASET validation.
    if (dsDn.bonuslen >= 40u) {
        const uint64_t snapZap32 = rdLe64(dsDn.bonus + 32u);
        readSnapnamesEntries(osr, mosMeta, dsObjId, snapZap32, snaps);
    }
    if (snaps.empty() && dsDn.bonuslen >= 48u) {
        const uint64_t snapZap40 = rdLe64(dsDn.bonus + 40u);
        readSnapnamesEntries(osr, mosMeta, dsObjId, snapZap40, snaps);
    }
    if (snaps.empty()) return;

    const std::string livePrefix = datasetPath.empty() ? std::string() : ("/" + datasetPath);
    for (const auto& sp : snaps) {
        const std::string& snapName = sp.first;
        const uint64_t snapDsObj = sp.second;
        if (!visitedDatasets.insert(snapDsObj).second) continue;
        Dnode snapDsDn;
        if (!osr.readObjectDnode(mosMeta, snapDsObj, snapDsDn)) continue;
        Blkptr snapZplBp;
        if (!decodeDatasetBp(snapDsDn, snapZplBp)) continue;
        const std::string snapPrefix = livePrefix + "/.zfs/snapshot/" + snapName;
        std::string snapErr;
        walkZplObjset(osr, snapZplBp, snapPrefix, datasetPath, nodesOut, nodeDatasetsOut, snapErr);
    }
}

void walkDslDirRecursive(ObjsetReader& osr, const Dnode& mosMeta,
                         uint64_t dslDirObj, const std::string& datasetPath,
                         unsigned depth, const std::string* rawSecret,
                         std::set<uint64_t>& visitedDirs,
                         std::set<uint64_t>& visitedDatasets,
                         std::vector<ZfsNode>& nodesOut,
                         std::vector<std::string>& nodeDatasetsOut,
                         std::string& rootErrOut, bool& anyDatasetWalked) {
    if (depth > kMaxDatasetDepth) return;
    if (dslDirObj == 0 || !visitedDirs.insert(dslDirObj).second) return;

    Dnode dslDirDn;
    if (!osr.readObjectDnode(mosMeta, dslDirObj, dslDirDn)) {
        if (depth == 0 && rootErrOut.empty()) rootErrOut = "root dsl_dir unreadable";
        return;
    }

    // Preserve and restore dataset encryption key scope across recursive child datasets.
    struct KeyScopeGuard {
        ObjsetReader& reader;
        const ZfsCryptoKey* prev;
        ~KeyScopeGuard() { reader.setCryptoKey(prev); }
    } keyGuard{osr, osr.cryptoKey()};

    ZfsCryptoKey localUnwrappedKey;
    bool canWalkHead = true;
    DslCryptoKeyInfo dslKeyInfo;
    if (readDslCryptoKey(osr, mosMeta, dslDirDn, dslKeyInfo)) {
        if (rawSecret && !rawSecret->empty()) {
            if (!unwrapDslCryptoKey(dslKeyInfo, *rawSecret, localUnwrappedKey)) {
                if (depth == 0) {
                    rootErrOut = "wrong ZFS passphrase or corrupted dsl_crypto_key MAC";
                    return;
                }
                canWalkHead = false;
            } else {
                osr.setCryptoKey(&localUnwrappedKey);
            }
        } else if (!osr.hasCryptoKey()) {
            if (depth == 0) {
                rootErrOut = "encrypted ZFS dataset requires a passphrase or key";
                return;
            }
            canWalkHead = false;
        }
    } else if (depth == 0 && rawSecret && !rawSecret->empty() && !osr.hasCryptoKey()) {
        uint8_t zeroSalt[8]{};
        if (parseZfsSecretToKey(*rawSecret, zeroSalt, localUnwrappedKey)) {
            osr.setCryptoKey(&localUnwrappedKey);
        }
    }

    // 1. Walk this dsl_dir's head dataset (dd_head_dataset_obj @ bonus + 8) and its snapshots.
    const uint64_t headDsObj = (dslDirDn.bonuslen >= 16u) ? rdLe64(dslDirDn.bonus + 8u) : 0;
    if (canWalkHead && headDsObj != 0 && visitedDatasets.insert(headDsObj).second) {
        Dnode dsDn;
        if (!osr.readObjectDnode(mosMeta, headDsObj, dsDn)) {
            if (depth == 0 && rootErrOut.empty()) rootErrOut = "head dataset unreadable";
        } else {
            Blkptr zplbp;
            if (!decodeDatasetBp(dsDn, zplbp)) {
                if (depth == 0 && rootErrOut.empty()) rootErrOut = "dataset bonus too small";
            } else {
                const std::string livePrefix = datasetPath.empty() ? std::string() : ("/" + datasetPath);
                std::string dsErr;
                if (walkZplObjset(osr, zplbp, livePrefix, datasetPath,
                                  nodesOut, nodeDatasetsOut, dsErr)) {
                    anyDatasetWalked = true;
                } else if (depth == 0 && rootErrOut.empty()) {
                    rootErrOut = dsErr;
                }
                walkDslDatasetSnapshots(osr, mosMeta, dsDn, headDsObj, datasetPath,
                                        visitedDatasets, nodesOut, nodeDatasetsOut);
            }
        }
    } else if (depth == 0 && headDsObj == 0 && rootErrOut.empty()) {
        rootErrOut = "empty root dsl_dir";
    }

    // 2. Recursively traverse nested child datasets via dd_child_dir_zapobj (@ bonus + 32).
    if (dslDirDn.bonuslen >= 40u) {
        const uint64_t childDirZapObj = rdLe64(dslDirDn.bonus + 32u);
        if (childDirZapObj != 0) {
            Dnode childZapDn;
            if (osr.readObjectDnode(mosMeta, childDirZapObj, childZapDn)) {
                std::vector<ZapEntry> childDirs;
                enumerateZap(osr, childZapDn, childDirs);
                for (const auto& e : childDirs) {
                    if (e.name.empty() || e.name == "." || e.name == ".." || e.name[0] == '$') {
                        continue; // skip internal MOS dirs ($MOS, $FREE, $ORIGIN)
                    }
                    const uint64_t childDslObj = zapEntryU64(e, (1ULL << 48));
                    if (childDslObj == 0) continue;
                    const std::string childPath =
                        datasetPath.empty() ? e.name : (datasetPath + "/" + e.name);
                    walkDslDirRecursive(osr, mosMeta, childDslObj, childPath, depth + 1u,
                                        rawSecret, visitedDirs, visitedDatasets,
                                        nodesOut, nodeDatasetsOut, rootErrOut, anyDatasetWalked);
                }
            }
        }
    }
}

WalkDetailedResult walkZfsWithReaderDetailed(ObjsetReader& osr, const Uberblock& ub,
                                             const std::string* rawSecret = nullptr) {
    WalkDetailedResult out;
    out.walk.txg = ub.txg;

    // 1. MOS root objset
    Blkptr rootbp;
    decodeBlkptr(ub.rootbp, rootbp);
    std::vector<uint8_t> mosBlock;
    if (!osr.readBlock(rootbp, mosBlock, nullptr) || mosBlock.size() < 512u) {
        out.walk.err = "MOS root block unreadable";
        return out;
    }
    Dnode mosMeta;
    if (!parseDnode(mosBlock.data(), mosMeta)) {
        out.walk.err = "MOS meta dnode corrupt";
        return out;
    }
    // 2. object 0 in MOS = object directory ZAP
    Dnode objDirDn;
    if (!osr.readObjectDnode(mosMeta, 0, objDirDn)) {
        out.walk.err = "MOS object directory unreadable";
        return out;
    }
    std::vector<ZapEntry> mosEntries;
    enumerateZap(osr, objDirDn, mosEntries);
    uint64_t rootDatasetObj = 0;
    for (const auto& e : mosEntries) {
        if (e.name == "root_dataset") rootDatasetObj = zapEntryU64(e, (1ULL << 48));
    }
    if (rootDatasetObj == 0) {
        out.walk.err = "no root_dataset in MOS";
        return out;
    }

    // 3. Recursively walk root_dataset, all nested child datasets, and all snapshots.
    std::set<uint64_t> visitedDirs;
    std::set<uint64_t> visitedDatasets;
    std::string rootErr;
    bool anyDatasetWalked = false;
    walkDslDirRecursive(osr, mosMeta, rootDatasetObj, "", 0u, rawSecret,
                        visitedDirs, visitedDatasets,
                        out.walk.nodes, out.nodeDatasets, rootErr, anyDatasetWalked);
    if (!anyDatasetWalked) {
        out.walk.err = rootErr.empty() ? "no readable ZPL dataset found" : rootErr;
        return out;
    }
    out.walk.ok = true;
    return out;
}

UberScan scanMultiVdevUberblocks(const std::vector<ZfsVdevSource>& vdevs,
                                 uint64_t primaryPartSize) {
    UberScan scan;
    if (vdevs.empty() || !vdevs[0].reader) return scan;
    scan = scanUberblocks(*vdevs[0].reader, vdevs[0].partStart, primaryPartSize);
    for (size_t vi = 1; vi < vdevs.size(); ++vi) {
        if (!vdevs[vi].reader) continue;
        const uint64_t diskSz = vdevs[vi].reader->getDiskSize();
        const uint64_t vdSize = (diskSz > vdevs[vi].partStart) ? (diskSz - vdevs[vi].partStart) : 0;
        if (vdSize < kLabelSize) continue;
        UberScan extra = scanUberblocks(*vdevs[vi].reader, vdevs[vi].partStart, vdSize);
        if (extra.found) {
            scan.all.insert(scan.all.end(), extra.all.begin(), extra.all.end());
            scan.found = true;
        }
    }
    if (scan.found && !scan.all.empty()) {
        std::sort(scan.all.begin(), scan.all.end(), [](const Uberblock& a, const Uberblock& b) {
            return a.txg > b.txg;
        });
        scan.best = scan.all.front();
    }
    return scan;
}

ZfsWalkResult walkZfsMultiVdevWithHistory(const std::vector<ZfsVdevSource>& vdevs,
                                          uint64_t primaryPartSize,
                                          const ZfsCryptoKey* cryptoKey = nullptr,
                                          const std::string* rawSecret = nullptr) {
    ZfsWalkResult res;
    if (vdevs.empty() || !vdevs[0].reader) {
        res.err = "no ZFS vdevs supplied";
        return res;
    }
    UberScan scan = scanMultiVdevUberblocks(vdevs, primaryPartSize);
    if (!scan.found || scan.all.empty()) {
        res.err = "no valid ZFS uberblock found";
        return res;
    }
    ObjsetReader osr(vdevs, cryptoKey);
    WalkDetailedResult best = walkZfsWithReaderDetailed(osr, scan.best, rawSecret);
    if (!best.walk.ok) return best.walk;

    res = std::move(best.walk);
    std::set<std::string> seenPaths;
    std::set<HistNodeKey> seenKeys;
    for (size_t i = 0; i < res.nodes.size(); ++i) {
        const auto& n = res.nodes[i];
        seenPaths.insert(n.path);
        const std::string ds = (i < best.nodeDatasets.size()) ? best.nodeDatasets[i] : std::string();
        seenKeys.insert({ds, n.objectId, n.size, n.mtimeSec});
    }

    std::set<uint64_t> seenTxg;
    seenTxg.insert(scan.best.txg);
    unsigned probed = 0;
    for (const Uberblock& ub : scan.all) {
        if (!seenTxg.insert(ub.txg).second) continue;
        if (++probed > 8u) break;
        ObjsetReader histOsr(vdevs, cryptoKey);
        WalkDetailedResult older = walkZfsWithReaderDetailed(histOsr, ub, rawSecret);
        if (!older.walk.ok) continue;
        for (size_t i = 0; i < older.walk.nodes.size(); ++i) {
            auto& n = older.walk.nodes[i];
            const std::string ds =
                (i < older.nodeDatasets.size()) ? older.nodeDatasets[i] : std::string();
            const HistNodeKey key{ds, n.objectId, n.size, n.mtimeSec};
            if (seenKeys.count(key) || seenPaths.count(n.path)) continue;
            n.deleted = true;
            seenKeys.insert(key);
            seenPaths.insert(n.path);
            res.nodes.push_back(std::move(n));
        }
    }
    return res;
}

bool isDslDirTreeEncrypted(ObjsetReader& osr, const Dnode& mosMeta,
                           uint64_t dslDirObj, unsigned depth,
                           std::set<uint64_t>& visitedDirs) {
    if (depth > kMaxDatasetDepth || dslDirObj == 0 || !visitedDirs.insert(dslDirObj).second) {
        return false;
    }
    Dnode dirDn;
    if (!osr.readObjectDnode(mosMeta, dslDirObj, dirDn)) return false;
    DslCryptoKeyInfo dslKeyInfo;
    if (readDslCryptoKey(osr, mosMeta, dirDn, dslKeyInfo)) return true;

    const uint64_t headDsObj = (dirDn.bonuslen >= 16u) ? rdLe64(dirDn.bonus + 8u) : 0;
    if (headDsObj != 0) {
        Dnode dsDn;
        if (osr.readObjectDnode(mosMeta, headDsObj, dsDn)) {
            Blkptr dsBp;
            if (decodeDatasetBp(dsDn, dsBp) && dsBp.encrypted) return true;
        }
    }
    if (dirDn.bonuslen >= 40u) {
        const uint64_t childDirZapObj = rdLe64(dirDn.bonus + 32u);
        if (childDirZapObj != 0) {
            Dnode childZapDn;
            if (osr.readObjectDnode(mosMeta, childDirZapObj, childZapDn)) {
                std::vector<ZapEntry> childDirs;
                enumerateZap(osr, childZapDn, childDirs);
                for (const auto& e : childDirs) {
                    if (e.name.empty() || e.name == "." || e.name == ".." || e.name[0] == '$') {
                        continue;
                    }
                    const uint64_t childDslObj = zapEntryU64(e, (1ULL << 48));
                    if (isDslDirTreeEncrypted(osr, mosMeta, childDslObj, depth + 1u, visitedDirs)) {
                        return true;
                    }
                }
            }
        }
    }
    return false;
}

} // namespace

ZfsWalkResult walkZfsWithReader(ObjsetReader& osr, const Uberblock& ub,
                                const std::string* rawSecret = nullptr) {
    return walkZfsWithReaderDetailed(osr, ub, rawSecret).walk;
}

ZfsWalkResult walkZfsAt(DiskReader& reader, uint64_t partStart, uint64_t partSize,
                        const Uberblock& ub) {
    (void)partSize;
    ObjsetReader osr(reader, partStart);
    return walkZfsWithReader(osr, ub);
}

ZfsWalkResult walkZfsMultiVdev(const std::vector<ZfsVdevSource>& vdevs,
                               uint64_t primaryPartSize,
                               const ZfsCryptoKey* cryptoKey) {
    ZfsWalkResult res;
    if (vdevs.empty() || !vdevs[0].reader) {
        res.err = "no ZFS vdevs supplied";
        return res;
    }
    UberScan scan = scanMultiVdevUberblocks(vdevs, primaryPartSize);
    if (!scan.found) {
        res.err = "no valid ZFS uberblock found";
        return res;
    }
    ObjsetReader osr(vdevs, cryptoKey);
    return walkZfsWithReader(osr, scan.best);
}

ZfsWalkResult walkZfsMultiVdevWithSecret(const std::vector<ZfsVdevSource>& vdevs,
                                         uint64_t primaryPartSize,
                                         const std::string& secret) {
    ZfsWalkResult res;
    if (vdevs.empty() || !vdevs[0].reader) {
        res.err = "no ZFS vdevs supplied";
        return res;
    }
    UberScan scan = scanMultiVdevUberblocks(vdevs, primaryPartSize);
    if (!scan.found) {
        res.err = "no valid ZFS uberblock found";
        return res;
    }
    ObjsetReader osr(vdevs, nullptr);
    return walkZfsWithReader(osr, scan.best, secret.empty() ? nullptr : &secret);
}

ZfsWalkResult walkZfs(DiskReader& reader, uint64_t partStart, uint64_t partSize) {
    auto poolVol = std::dynamic_pointer_cast<ZfsPoolVolume>(reader.raidBackend());
    if (poolVol && !poolVol->vdevSources().empty()) {
        ZfsWalkResult res = walkZfsMultiVdev(poolVol->vdevSources(), poolVol->primaryPartSize(), nullptr);
        for (auto& node : res.nodes) {
            for (auto& run : node.runs) {
                run.physByte += poolVol->vdevLinearBase(run.vdevId);
            }
        }
        return res;
    }
    ZfsWalkResult res;
    UberScan scan = scanUberblocks(reader, partStart, partSize);
    if (!scan.found) {
        res.err = "no valid ZFS uberblock found";
        return res;
    }
    return walkZfsAt(reader, partStart, partSize, scan.best);
}

ZfsWalkResult walkZfsWithHistory(DiskReader& reader, uint64_t partStart, uint64_t partSize) {
    auto poolVol = std::dynamic_pointer_cast<ZfsPoolVolume>(reader.raidBackend());
    if (poolVol && !poolVol->vdevSources().empty()) {
        ZfsWalkResult res = walkZfsMultiVdevWithHistory(
            poolVol->vdevSources(), poolVol->primaryPartSize(), nullptr, nullptr);
        for (auto& node : res.nodes) {
            for (auto& run : node.runs) {
                run.physByte += poolVol->vdevLinearBase(run.vdevId);
            }
        }
        return res;
    }
    return walkZfsMultiVdevWithHistory({{0, &reader, partStart}}, partSize, nullptr, nullptr);
}

bool ZfsObjects::readBlock(const Blkptr& bp, std::vector<uint8_t>& out, bool* checksumOk) const {
    ObjsetReader osr(vdevs_, cryptoKey_);
    return osr.readBlock(bp, out, checksumOk);
}

// ---- scan integration ----------------------------------------------------------

bool zfsInflateBlock(uint8_t codec, const uint8_t* in, size_t inSize,
                     std::vector<uint8_t>& out, size_t outLogical) {
    out.resize(outLogical);
    if (codec == kCompLz4) {
        if (inSize < 4) return false;
        const uint32_t clen = (static_cast<uint32_t>(in[0]) << 24) |
                              (static_cast<uint32_t>(in[1]) << 16) |
                              (static_cast<uint32_t>(in[2]) << 8) |
                              static_cast<uint32_t>(in[3]);
        if (clen == 0 || clen + 4 > inSize) return false;
        const int got = LZ4_decompress_safe(
            reinterpret_cast<const char*>(in + 4), reinterpret_cast<char*>(out.data()),
            static_cast<int>(clen), static_cast<int>(outLogical));
        if (got != static_cast<int>(outLogical)) {
            if (got < 0) return false;
            out.resize(static_cast<size_t>(got));
        }
        return true;
    }
    if (codec == kCompLzjb)
        return lzjbDecompress(in, inSize, out.data(), outLogical);
    if (codec >= kCompGzip1 && codec <= kCompGzip9) {
        uLongf dstlen = static_cast<uLongf>(outLogical);
        if (::uncompress(out.data(), &dstlen, in, static_cast<uLong>(inSize)) != Z_OK)
            return false;
        out.resize(static_cast<size_t>(dstlen));
        return true;
    }
    if (codec == kCompZle) {
        size_t ip = 0, op = 0;
        while (ip < inSize && op < outLogical) {
            int len = 1 + in[ip++];
            if (len <= 64) {
                if (ip + len > inSize || op + len > outLogical) return false;
                std::memcpy(out.data() + op, in + ip, static_cast<size_t>(len));
                ip += static_cast<size_t>(len);
                op += static_cast<size_t>(len);
            } else {
                len -= 64;
                if (op + len > outLogical) return false;
                op += static_cast<size_t>(len);
            }
        }
        return true;
    }
    if (codec == kCompZstd) {
        if (inSize < 8) return false;
        const uint32_t csize = (static_cast<uint32_t>(in[0]) << 24) |
                               (static_cast<uint32_t>(in[1]) << 16) |
                               (static_cast<uint32_t>(in[2]) << 8) |
                               static_cast<uint32_t>(in[3]);
        if (csize == 0 || 8ull + static_cast<uint64_t>(csize) > inSize) return false;
        const size_t got = ZSTD_decompress(out.data(), outLogical, in + 8, csize);
        if (ZSTD_isError(got)) return false;
        if (got < outLogical) out.resize(got);
        return true;
    }
    return false;
}

static bool emitZfsRecords(const ZfsWalkResult& walk, uint64_t partitionOffsetBytes,
                           uint64_t partitionSizeBytes, uint32_t sectorSize,
                           const std::function<void(const FileRecord&)>& callback,
                           std::atomic<bool>* isRunning) {
    {
        FileRecord vol;
        vol.id = -1;
        vol.name = "Zfs_Volume";
        vol.path = "/";
        vol.sizeBytes = partitionSizeBytes;
        vol.startSector = partitionOffsetBytes / sectorSize;
        vol.endSector = (partitionOffsetBytes + partitionSizeBytes + sectorSize - 1) / sectorSize;
        vol.status = 1;
        vol.confidence = 90;
        vol.category = "System";
        vol.source = "zfs_volume";
        callback(vol);
    }

    int64_t fileIndex = 0;
    for (const auto& n : walk.nodes) {
        if (isRunning && !isRunning->load()) break;
        FileRecord fr;
        fr.id = ++fileIndex;
        fr.name = n.name;
        fr.path = n.path;
        fr.sizeBytes = n.size;
        fr.mftRef = static_cast<int64_t>(n.objectId);
        fr.createdAt = n.crtimeSec;
        fr.modifiedAt = n.mtimeSec;
        uint64_t firstPhys = UINT64_MAX, lastEnd = 0;
        for (const auto& r : n.runs) {
            if (r.physByte % sectorSize != 0) continue;
            FileRecord::DataRun run;
            run.startSector = r.physByte / sectorSize;
            run.sectorCount = (r.physBytes + sectorSize - 1) / sectorSize;
            run.byteCount = r.logicalBytes;
            run.zfsCodec = r.codec;
            fr.runs.push_back(run);
            if (r.physByte < firstPhys) firstPhys = r.physByte;
            const uint64_t e = run.startSector + run.sectorCount;
            if (e > lastEnd) lastEnd = e;
        }
        if (firstPhys != UINT64_MAX) {
            fr.startSector = firstPhys / sectorSize;
            fr.endSector = lastEnd;
        }
        // For authenticated encrypted files, BP_IS_EMBEDDED inline files, and BP_IS_GANG
        // reconstructed files (<= 64 MiB), emit plaintext as residentData for byte-exact recovery.
        if (!n.decryptedData.empty()) {
            fr.residentData = n.decryptedData;
        }
        fr.status = n.deleted ? 0 : 1;
        int conf = n.deleted ? 55 : 90;
        if (n.checksumBad) conf = 40;
        if (n.unsupportedCodec) conf = std::min<int>(conf, 25);
        fr.confidence = conf;
        fr.category = n.isDir ? "Directory" : "File";
        fr.source = n.deleted ? "zfs_deleted" : "zfs";
        callback(fr);
    }
    return true;
}

bool parseZfsSecretToKey(const std::string& secret, const uint8_t salt[8],
                         ZfsCryptoKey& out) {
    out.scrub();
    out.useCcm = false;
    out.derivePerBlockKey = true;
    if (secret.empty()) return false;
    std::string s = secret;
    if (s.size() > 4 && (s.compare(0, 4, "ccm:") == 0 || s.compare(0, 4, "CCM:") == 0)) {
        out.useCcm = true;
        s.erase(0, 4);
    } else if (s.size() > 4 && (s.compare(0, 4, "gcm:") == 0 || s.compare(0, 4, "GCM:") == 0)) {
        out.useCcm = false;
        s.erase(0, 4);
    }
    uint32_t iters = 350000u;
    if (s.compare(0, 6, "iters=") == 0) {
        const size_t colon = s.find(':');
        if (colon != std::string::npos && colon > 6) {
            uint32_t parsed = 0;
            bool ok = true;
            for (size_t i = 6; i < colon; ++i) {
                if (s[i] < '0' || s[i] > '9') { ok = false; break; }
                parsed = parsed * 10u + static_cast<uint32_t>(s[i] - '0');
            }
            if (ok && parsed >= 1000u && parsed <= 10000000u) {
                iters = parsed;
                s.erase(0, colon + 1);
            }
        }
    }
    std::vector<uint8_t> raw;
    if (parseHexBytes(s, raw)) {
        out.key = std::move(raw);
        return true;
    }
    return deriveZfsPassphraseKey(s, salt, iters, 32u, out.key);
}

bool isZfsDatasetEncrypted(DiskReader& reader, uint64_t partStart, uint64_t partSize) {
    // 1. Check vdev label nvlist for "features_for_read" containing encryption feature.
    std::vector<std::pair<std::string, NvValue>> nv;
    std::string nvErr;
    if (readVdevLabelNvlist(reader, partStart, nv, nvErr)) {
        for (const auto& kv : nv) {
            if (kv.first == "features_for_read" && kv.second.kind == NvValue::kNvlist) {
                std::vector<std::pair<std::string, NvValue>> feats;
                if (parseNvlist(kv.second.nvlistBytes.data(), kv.second.nvlistBytes.size(), feats, nvErr)) {
                    for (const auto& fk : feats) {
                        if (fk.first.find("encryption") != std::string::npos) return true;
                    }
                }
            }
        }
    }
    // 2. Scan uberblocks and inspect MOS root_dataset and nested child dsl_dirs.
    auto poolVol = std::dynamic_pointer_cast<ZfsPoolVolume>(reader.raidBackend());
    std::vector<ZfsVdevSource> vdevs;
    uint64_t scanSize = partSize;
    if (poolVol && !poolVol->vdevSources().empty()) {
        vdevs = poolVol->vdevSources();
        scanSize = poolVol->primaryPartSize();
    } else {
        vdevs.push_back({0, &reader, partStart});
    }
    UberScan scan = scanMultiVdevUberblocks(vdevs, scanSize);
    if (!scan.found) return false;
    Blkptr rootBp;
    decodeBlkptr(scan.best.rootbp, rootBp);
    if (rootBp.encrypted) return true;

    ObjsetReader osr(vdevs, nullptr);
    std::vector<uint8_t> mosOs;
    if (!osr.readBlock(rootBp, mosOs, nullptr) || mosOs.size() < 512u) return false;
    Dnode mosMeta;
    if (!parseDnode(mosOs.data(), mosMeta)) return false;
    Dnode objDirDn;
    if (!osr.readObjectDnode(mosMeta, 0, objDirDn)) return false;
    std::vector<ZapEntry> entries;
    enumerateZap(osr, objDirDn, entries);
    uint64_t rootDsObj = 0;
    for (const auto& e : entries) {
        if (e.name == "root_dataset") { rootDsObj = zapEntryU64(e, (1ULL << 48)); break; }
    }
    if (!rootDsObj) return false;
    std::set<uint64_t> visitedDirs;
    return isDslDirTreeEncrypted(osr, mosMeta, rootDsObj, 0u, visitedDirs);
}

bool scanZfsAt(DiskReader& reader, std::function<void(const FileRecord&)> callback,
               std::atomic<bool>* isRunning, uint64_t partitionOffsetBytes,
               uint64_t partitionSizeBytes) {
    if (!callback) return false;
    if (partitionSizeBytes == 0) {
        partitionSizeBytes = reader.getDiskSize() > partitionOffsetBytes
                                 ? reader.getDiskSize() - partitionOffsetBytes
                                 : 0;
    }

    const bool hasSecret = reader.hasZfsSecret();
    std::string secret = hasSecret ? reader.zfsSecret() : std::string();
    const std::string* secretPtr = hasSecret ? &secret : nullptr;

    ZfsWalkResult walk;
    auto poolVol = std::dynamic_pointer_cast<ZfsPoolVolume>(reader.raidBackend());
    if (poolVol && !poolVol->vdevSources().empty()) {
        walk = walkZfsMultiVdevWithHistory(poolVol->vdevSources(), poolVol->primaryPartSize(),
                                           nullptr, secretPtr);
        for (auto& node : walk.nodes) {
            for (auto& run : node.runs) {
                run.physByte += poolVol->vdevLinearBase(run.vdevId);
            }
        }
    } else {
        std::vector<ZfsVdevSource> single = {{0, &reader, partitionOffsetBytes}};
        walk = walkZfsMultiVdevWithHistory(single, partitionSizeBytes, nullptr, secretPtr);
    }
    if (!secret.empty()) {
        volatile char* sp = &secret[0];
        for (size_t i = 0; i < secret.size(); ++i) sp[i] = 0;
        secret.clear();
    }
    if (!walk.ok) return false;
    const uint32_t sectorSize = reader.getSectorSize() ? reader.getSectorSize() : 512u;
    return emitZfsRecords(walk, partitionOffsetBytes, partitionSizeBytes, sectorSize,
                          callback, isRunning);
}

bool scanZfsRaidzAt(const ZfsRaidzSources& src,
                    std::function<void(const FileRecord&)> callback,
                    std::atomic<bool>* isRunning, uint64_t partitionSizeBytes) {
    if (!callback || src.children.empty() || !src.children[0]) return false;
    std::vector<std::shared_ptr<DiskReader>> shared;
    shared.reserve(src.children.size());
    for (DiskReader* c : src.children)
        shared.emplace_back(c, [](DiskReader*) {});
    std::shared_ptr<VirtualVolume> vol =
        assembleZfsRaidzVolume(shared, src.childPartStart, src.geom);
    if (!vol) return false;
    DiskReader reader;
    reader.setRaidBackend(vol);
    const uint64_t cap = vol->capacity();
    return scanZfsAt(reader, callback, isRunning, 0,
                     partitionSizeBytes ? std::min<uint64_t>(partitionSizeBytes, cap) : cap);
}

} // namespace zfs
} // namespace byteback
