#pragma once

// Read-only ZFS (OpenZFS) recovery parser.
//
// Implemented from the OpenZFS 2.2.x on-disk layout (sys/spa.h, sys/dnode.h,
// sys/zap_impl.h, sys/zap_leaf.h, sys/sa_impl.h, sys/dmu_objset.h, sys/zio_crypt.h,
// sys/dsl_crypt.h):
//  - vdev labels L0..L3 (256 KiB each), nvlist is XDR big-endian
//  - uberblock ring 128 KiB at +128 KiB in the label, slots 1 KiB apart,
//    magic 0x00BAB10C; highest valid ub_txg wins
//  - blkptr_t 128 bytes: dva[3], blk_prop, blk_pad[2], blk_phys_birth,
//    blk_birth, blk_fill (high 32 bits = BP_GET_IV2 when encrypted),
//    blk_cksum[4] (zc_word[0]=salt, zc_word[1]=iv[0..7], zc_word[2..3]=16B MAC)
//  - physical byte = 4 MiB + (dva_offset << 9) for single-device vdevs
//  - MOS: uberblock -> objset -> object 0 ZAP "root_dataset" -> dsl_dir ->
//    dsl_crypto_key (when encrypted) + dsl_dataset -> ds_bp -> ZPL objset ->
//    master node ZAP "ROOT"
//  - OpenZFS native encryption: PBKDF2-HMAC-SHA256 wrapping key -> AES-GCM/CCM
//    dsl_crypto_key unwrap -> per-block RFC 5869 HKDF-SHA512 key derivation ->
//    AES-128/192/256-GCM/CCM decryption with AAD for DMU_OT_DNODE metadata blocks
//  - micro-ZAP (ZBT_MICRO) and fat-ZAP (ZBT_HEADER + leaf chunks) directories
//  - ZPL attributes through SA (system attributes) bonus buffer layouts
//
// RAID-Z1/Z2/Z3 stripes are assembled through ZfsRaidzVolume; mirrors serve the
// first readable copy. lzjb, lz4, gzip, zle and zstd decompression are
// implemented in-process.

#include "byteback_io.h"

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace byteback {

class DiskReader;
struct FileRecord;

namespace zfs {

constexpr uint64_t kUberblockMagic = 0x00BAB10CULL;
constexpr uint64_t kLabelSize = 256 * 1024;
constexpr uint64_t kUberblockRingOff = 128 * 1024;
constexpr uint32_t kUberblockSlots = 128;
constexpr uint64_t kDataStart = 4 * 1024 * 1024; // after 2 labels + boot area
constexpr uint64_t kZapMagic = 0x2F52AB2ABULL;
constexpr uint64_t kZbtLeaf = (1ULL << 63) + 0;
constexpr uint64_t kZbtHeader = (1ULL << 63) + 1;
constexpr uint64_t kZbtMicro = (1ULL << 63) + 3;
constexpr uint32_t kZapLeafMagic = 0x2AB1EAF;
constexpr uint32_t kSaMagic = 0x2F505A;

// zio_compress values (zio_compress_table in zio_compress.c — positional!)
enum Compress : uint8_t {
    kCompInherit = 0, kCompOn, kCompOff, kCompLzjb, kCompEmpty,
    kCompGzip1, kCompGzip2, kCompGzip3, kCompGzip4, kCompGzip5, kCompGzip6,
    kCompGzip7, kCompGzip8, kCompGzip9, kCompZle, kCompLz4, kCompZstd,
};

// zio_checksum values of interest
enum Checksum : uint8_t {
    kSumInherit = 0, kSumOn, kSumOff, kSumLabel, kSumGangHeader, kSumZilog,
    kSumFletcher2, kSumFletcher4, kSumSha256,
};

// OpenZFS zio_crypt_t cipher suites (sys/zio_crypt.h)
enum CryptSuite : uint64_t {
    kCryptInherit = 0,
    kCryptOn = 1,
    kCryptOff = 2,
    kCryptAes128Ccm = 3,
    kCryptAes192Ccm = 4,
    kCryptAes256Ccm = 5,
    kCryptAes128Gcm = 6,
    kCryptAes192Gcm = 7,
    kCryptAes256Gcm = 8,
};

struct Uberblock {
    uint64_t txg = 0;
    uint64_t timestamp = 0;
    uint64_t version = 0;
    uint8_t rootbp[128]{}; // raw MOS root blkptr
    bool byteSwapped = false;
};

struct Blkptr {
    uint64_t dvaVdev[3]{};
    uint64_t dvaOffset[3]{};   // in 512-byte units
    uint64_t dvaAsize[3]{};    // bytes
    uint64_t lsize = 0;
    uint64_t psize = 0;
    uint8_t compress = 0;
    uint8_t checksum = 0;
    uint8_t type = 0;
    uint8_t level = 0;
    bool embedded = false;
    bool encrypted = false;
    bool authenticated = false;
    bool dedup = false;
    bool byteSwapped = false;
    uint64_t birth = 0;
    uint64_t fill = 0;
    uint8_t cryptSalt[8]{};  // OpenZFS zc_word[0] (or dva[2] low 64 bits) when BP_IS_ENCRYPTED
    uint8_t cryptIv[12]{};   // OpenZFS zc_word[1] + BP_GET_IV2 (or dva[2] hi32 + blk_pad[0])
    uint8_t cryptMac[16]{};  // OpenZFS blk_cksum.zc_word[2..3] (bytes 112..127)
    uint64_t cksum[4]{};     // blk_cksum.zc_word[0..3]
};

// Multi-vdev pool descriptor: maps top-level vdev id -> (reader, partition start).
struct ZfsVdevSource {
    uint64_t vdevId = 0;
    DiskReader* reader = nullptr;
    uint64_t partStart = 0;
};

// OpenZFS native encryption dataset key (AES-128/192/256 GCM or CCM) with RAII DSE-proof scrubbing.
struct ZfsCryptoKey {
    std::vector<uint8_t> key;       // 16, 24, or 32 bytes (master key or direct block key)
    std::vector<uint8_t> hmacKey;   // optional 64-byte HMAC-SHA512 key from dsl_crypto_key
    bool useCcm = false;            // false = AES-GCM (OpenZFS default), true = AES-CCM
    bool derivePerBlockKey = true;  // true = HKDF-SHA512(key, bp.cryptSalt, "ZFS encryption key")

    ZfsCryptoKey() = default;
    ZfsCryptoKey(std::vector<uint8_t> k, bool ccm = false, bool derivePerBlock = true)
        : key(std::move(k)), useCcm(ccm), derivePerBlockKey(derivePerBlock) {}
    ZfsCryptoKey(const ZfsCryptoKey&) = default;
    ZfsCryptoKey& operator=(const ZfsCryptoKey&) = default;
    ZfsCryptoKey(ZfsCryptoKey&& other) noexcept
        : key(std::move(other.key)), hmacKey(std::move(other.hmacKey)),
          useCcm(other.useCcm), derivePerBlockKey(other.derivePerBlockKey) {
        other.useCcm = false;
        other.derivePerBlockKey = true;
    }
    ZfsCryptoKey& operator=(ZfsCryptoKey&& other) noexcept {
        if (this != &other) {
            scrub();
            key = std::move(other.key);
            hmacKey = std::move(other.hmacKey);
            useCcm = other.useCcm;
            derivePerBlockKey = other.derivePerBlockKey;
            other.useCcm = false;
            other.derivePerBlockKey = true;
        }
        return *this;
    }
    ~ZfsCryptoKey() { scrub(); }

    void scrub() {
        if (!key.empty()) {
            volatile uint8_t* p = key.data();
            for (size_t i = 0; i < key.size(); ++i) p[i] = 0;
            key.clear();
        }
        if (!hmacKey.empty()) {
            volatile uint8_t* p = hmacKey.data();
            for (size_t i = 0; i < hmacKey.size(); ++i) p[i] = 0;
            hmacKey.clear();
        }
    }
};

// Parsed MOS dsl_crypto_key ZAP object metadata.
struct DslCryptoKeyInfo {
    bool valid = false;
    uint64_t cryptoObj = 0;
    uint64_t cryptSuite = kCryptAes256Gcm; // DSL_CRYPTO_KEY_CRYPT (3..8)
    uint64_t iterations = 350000;         // DSL_CRYPTO_KEY_ITERS / pbkdf2iters
    uint8_t salt[8]{};                    // DSL_CRYPTO_KEY_SALT / pbkdf2salt
    bool hasSalt = false;
    uint8_t iv[12]{};                     // DSL_CRYPTO_KEY_IV
    uint8_t mac[16]{};                    // DSL_CRYPTO_KEY_MAC
    std::vector<uint8_t> wrappedMasterKey; // DSL_CRYPTO_KEY_MASTER_KEY(_1)
    std::vector<uint8_t> wrappedHmacKey;   // DSL_CRYPTO_KEY_HMAC_KEY(_1)
};

// Pure-C++ FIPS 180-4 SHA-512, RFC 2104 HMAC-SHA512, and RFC 5869 HKDF-SHA512.
bool sha512(const uint8_t* data, size_t len, uint8_t digestOut[64]);
bool hmacSha512(const uint8_t* key, size_t keyLen,
                const uint8_t* msg, size_t msgLen, uint8_t macOut[64]);
bool hkdfSha512(const uint8_t* ikm, size_t ikmLen,
                const uint8_t* salt, size_t saltLen,
                const uint8_t* info, size_t infoLen,
                uint8_t* okmOut, size_t okmLen);

// Derive an OpenZFS dataset wrapping key from passphrase + 8-byte salt + iterations
// using PBKDF2-HMAC-SHA256.
bool deriveZfsPassphraseKey(const std::string& passphrase, const uint8_t salt[8],
                            uint32_t iterations, size_t keyBytes,
                            std::vector<uint8_t>& keyOut);

// Unwrap a MOS dsl_crypto_key (wrappedMasterKey + wrappedHmacKey) using passphrase
// (PBKDF2-HMAC-SHA256) or raw hex wrapping key via AES-GCM or AES-CCM. Fails closed on MAC mismatch.
bool unwrapDslCryptoKey(const DslCryptoKeyInfo& dslKey, const std::string& secret,
                        ZfsCryptoKey& keyOut);

// Parse a user-supplied ZFS unlock secret into a ZfsCryptoKey:
// accepts raw hex key (32/48/64 hex chars, optional "ccm:"/"gcm:" prefix)
// or derives a 256-bit key from a passphrase using PBKDF2-HMAC-SHA256 (default
// 350000 iters, or custom "iters=N:passphrase").
bool parseZfsSecretToKey(const std::string& secret, const uint8_t salt[8],
                         ZfsCryptoKey& out);

// Probe whether a ZFS pool/dataset at [partStart, partStart+partSize) uses
// OpenZFS native encryption (BP_IS_ENCRYPTED, dsl_dir crypto_key_obj, or encryption feature).
bool isZfsDatasetEncrypted(DiskReader& reader, uint64_t partStart, uint64_t partSize);

// Encode OpenZFS encryption parameters (salt, 96-bit IV, 128-bit MAC) into a raw 128-byte blkptr_t.
// useDva2Layout=false writes standard OpenZFS zc_word[0]/zc_word[1]/BP_SET_IV2/zc_word[2..3];
// useDva2Layout=true writes dva[2] low64=salt, dva[2] hi32 + blk_pad[0]=iv, zc_word[2..3]=mac.
void encodeEncryptedBlkptrCryptoParams(uint8_t raw[128], const uint8_t salt[8],
                                       const uint8_t iv[12], const uint8_t mac[16],
                                       bool useDva2Layout = false);

// Decrypt & authenticate one OpenZFS native-encrypted block (AES-128/192/256 GCM or CCM).
// Derives per-block key via HKDF-SHA512(key.key, bp.cryptSalt, "ZFS encryption key") when
// key.derivePerBlockKey is true, and verifies 16-byte MAC in bp.cryptMac with optional AAD.
bool zfsDecryptBlock(const Blkptr& bp, const ZfsCryptoKey& key,
                     const uint8_t* cipher, size_t cipherLen,
                     std::vector<uint8_t>& plainOut,
                     const uint8_t* aad = nullptr, size_t aadLen = 0);

// Encrypt & authenticate one OpenZFS DMU_OT_DNODE block with AAD over unencrypted dnode
// headers/blkptrs/spill-ptrs and AEAD encryption over encrypted dnode bonus buffers.
bool zfsEncryptDnodeBlock(const Blkptr& bp, const ZfsCryptoKey& key,
                          const uint8_t* plainBlock, size_t blockLen,
                          std::vector<uint8_t>& cipherOut, uint8_t macOut[16]);

// Decrypt & authenticate one OpenZFS DMU_OT_DNODE block verifying AAD over all unencrypted
// dnode headers/blkptrs/spill-ptrs and decrypting encrypted bonus buffers.
bool zfsDecryptDnodeBlock(const Blkptr& bp, const ZfsCryptoKey& key,
                          const uint8_t* rawBlock, size_t blockLen,
                          std::vector<uint8_t>& plainOut);

void decodeBlkptr(const uint8_t raw[128], Blkptr& out);

struct UberScan {
    bool found = false;
    Uberblock best;            // highest txg
    std::vector<Uberblock> all; // valid uberblocks, txg descending
};

// Scan all 4 vdev labels for valid uberblocks.
UberScan scanUberblocks(DiskReader& reader, uint64_t partStart, uint64_t partSize);

// XDR nvlist subset: flat lookup of uint64 / string / nested nvlist values.
struct NvValue {
    enum Kind { kNone, kU64, kStr, kNvlist, kNvlistArray } kind = kNone;
    uint64_t u64 = 0;
    std::string str;
    std::vector<uint8_t> nvlistBytes; // raw XDR bytes of nested nvlist/array element
};
// Parse one XDR nvlist blob; keys mapped to values. Nested nvlists keep raw
// bytes for a second-pass parse.
bool parseNvlist(const uint8_t* data, size_t len,
                 std::vector<std::pair<std::string, NvValue>>& out, std::string& err);

// Decompress lzjb stream (lsize bytes out). Returns false on malformed input.
bool lzjbDecompress(const uint8_t* in, size_t inLen, uint8_t* out, size_t outLen);

// Fletcher4 over little-endian 64-bit words (ZFS on-disk form).
void fletcher4(const uint8_t* data, size_t len, uint64_t out[4]);

// ZAP directory/attribute entry: name -> uint64 value + optional full raw byte array.
struct ZapEntry {
    std::string name;
    uint64_t value = 0; // first uint64 of the value
    std::vector<uint8_t> rawValue; // full raw bytes for fat-ZAP arrays (e.g. dsl_crypto_key)
    uint8_t intLen = 8;
};

class ZfsVolume; // fwd — the readable object graph

// One file or directory recovered from a ZPL objset.
struct ZfsNode {
    uint64_t objectId = 0;
    uint64_t parentObject = 0;
    std::string name;      // file name within its directory
    std::string path;      // resolved full path
    uint64_t size = 0;
    uint64_t mode = 0;
    uint64_t links = 0;
    int64_t mtimeSec = 0;
    int64_t crtimeSec = 0;
    bool isDir = false;
    bool deleted = false;
    bool encrypted = false;
    struct Run {
        uint64_t vdevId = 0;     // top-level vdev id (0 for single-vdev)
        uint64_t physByte = 0;   // vdev-relative (or linear pool) byte offset of the block
        uint64_t physBytes = 0;  // psize on disk
        uint64_t logicalBytes = 0; // lsize uncompressed
        uint64_t fileOffset = 0;
        uint8_t codec = 0;       // Compress values; 3=lzjb 4=lz4 supported
    };
    std::vector<Run> runs;
    std::vector<uint8_t> decryptedData; // Authenticated plaintext bytes for encrypted files (<= 64 MiB)
    bool unsupportedCodec = false;
    bool checksumBad = false;
};

// Walk the object graph of one ZPL dataset and emit all nodes.
struct ZfsWalkResult {
    bool ok = false;
    std::string err;
    std::vector<ZfsNode> nodes;
    uint64_t txg = 0;
    uint64_t poolGuid = 0;
    std::string datasetName;
};

// Full pipeline: scan uberblocks at [partStart, partStart+partSize), walk the
// MOS into the first ZPL dataset, emit nodes. vdev 0 only.
ZfsWalkResult walkZfs(DiskReader& reader, uint64_t partStart, uint64_t partSize);

// Multi-vdev & optional native-encrypted ZFS pool walk: resolves DVAs across all
// top-level vdevs (`dvaVdev > 0`) and decrypts encrypted blocks with `cryptoKey`.
ZfsWalkResult walkZfsMultiVdev(const std::vector<ZfsVdevSource>& vdevs,
                               uint64_t primaryPartSize,
                               const ZfsCryptoKey* cryptoKey = nullptr);

// Multi-vdev native-encrypted ZFS pool walk using a passphrase or hex wrapping key:
// reads MOS dsl_crypto_key ZAP object, unwraps (masterKey, hmacKey), and decrypts all blocks.
ZfsWalkResult walkZfsMultiVdevWithSecret(const std::vector<ZfsVdevSource>& vdevs,
                                         uint64_t primaryPartSize,
                                         const std::string& secret);

// Walk the best TXG plus older surviving TXG uberblocks; nodes that only
// exist in an older transaction are emitted with deleted=true.
ZfsWalkResult walkZfsWithHistory(DiskReader& reader, uint64_t partStart, uint64_t partSize);

// Decompress one physical block image into `out` (resized to outLogical).
// codec: 3=lzjb, 15=lz4, 5..13=gzip, 14=zle, 16=zstd. Exposed for the recovery-time run reader.
bool zfsInflateBlock(uint8_t codec, const uint8_t* in, size_t inSize,
                     std::vector<uint8_t>& out, size_t outLogical);

// On-demand streaming decrypted volume for an encrypted ZFS file: maps logical
// offsets to authenticated, decrypted, decompressed ZFS blocks without buffering
// the whole file in RAM. Scrubs its ZfsCryptoKey in destructor.
class ZfsDecryptedVolume final : public VirtualVolume {
public:
    struct BlockMapEntry {
        uint64_t fileOffset = 0;
        Blkptr bp;
    };

    ZfsDecryptedVolume(std::vector<ZfsVdevSource> vdevs,
                       ZfsCryptoKey key,
                       std::vector<BlockMapEntry> blocks,
                       uint64_t fileSize);
    ~ZfsDecryptedVolume() override;

    std::vector<uint8_t> read(size_t offset, size_t length) const override;
    uint64_t capacity() const override { return fileSize_; }
    std::string resumeKey() const override { return "zfs-decrypted"; }

private:
    std::vector<ZfsVdevSource> vdevs_;
    ZfsCryptoKey key_;
    std::vector<BlockMapEntry> blocks_;
    uint64_t fileSize_ = 0;
};

// ---- RAID-Z ---------------------------------------------------------------

// Geometry of one raidz top-level vdev, parsed from the vdev label nvlist.
struct ZfsRaidzGeometry {
    uint32_t nparity = 0;  // 1..3; 0 = vdev is not raidz
    uint32_t dcols = 0;    // number of children
    uint32_t ashift = 9;   // sector shift of every child
    uint64_t vdevId = 0;   // top-level vdev id the blkptr DVAs reference
};

// Parse the vdev_tree nvlist (raw XDR blob from the label) and fill `out`
// for the first raidz vdev found. Returns false when the tree is mirror/
// disk-only — in which case single-reader walking already covers the pool.
bool parseRaidzGeometry(const std::vector<uint8_t>& vdevTreeNvlist,
                        ZfsRaidzGeometry& out, std::string& err);

// Read the physical (still compressed) image of one raidz block.
// children[i] is the evidence reader for stripe column position i of the
// geometry; a nullptr entry marks a missing child reconstructed from parity.
// childPartStart[i] is the byte offset of the vdev inside each evidence
// image (usually the partition start the label scan reported).
// Returns false when more columns are missing than the parity level repairs.
bool raidzReadPhysical(const std::vector<DiskReader*>& children,
                       const std::vector<uint64_t>& childPartStart,
                       const ZfsRaidzGeometry& g, uint64_t logicalOffSectors,
                       uint64_t psizeBytes, std::vector<uint8_t>& out);

// GF(2^8) helpers exposed for tests: multiplication by 2 uses the x^8+x^4+
// x^3+x^2+1 primitive polynomial (reduction constant 0x1d).
uint8_t zfsGfMul(uint8_t a, uint8_t b);
uint8_t zfsGfPow2(unsigned exp);

// Read the vdev label nvlist of a single child (pool config).
bool readVdevLabelNvlist(DiskReader& reader, uint64_t partStart,
                         std::vector<std::pair<std::string, NvValue>>& out,
                         std::string& err);

// Parse the raidz geometry straight off one child evidence reader.
bool probeRaidzGeometry(DiskReader& reader, uint64_t partStart,
                        ZfsRaidzGeometry& geom);

// Multi-disk evidence set for a raidz pool: children in stripe order with
// the byte offset of the vdev inside each image.
struct ZfsRaidzSources {
    std::vector<DiskReader*> children;
    std::vector<uint64_t> childPartStart;
    ZfsRaidzGeometry geom;
};

// Synthetic single-vdev view of a whole raidz pool. Label reads below
// 4 MiB are served from the first present child; data reads are stripe-
// translated (and parity-rebuilt when children are missing). Installing
// it as a DiskReader raid backend lets the unmodified single-vdev walk,
// checksum, TXG-history and recovery paths run over a raidz pool.
class ZfsRaidzVolume : public VirtualVolume {
public:
    ZfsRaidzVolume(std::vector<std::shared_ptr<DiskReader>> children,
                   std::vector<uint64_t> partStarts, const ZfsRaidzGeometry& geom);
    std::vector<uint8_t> read(size_t offset, size_t length) const override;
    uint64_t capacity() const override { return capacity_; }
    std::string resumeKey() const override { return "zfs-raidz"; }

private:
    std::vector<std::shared_ptr<DiskReader>> children_; // owned; null = degraded
    std::vector<DiskReader*> rawChildren_;              // view into children_
    std::vector<uint64_t> partStarts_;
    ZfsRaidzGeometry geom_;
    uint64_t capacity_ = 0;
};

// Build the volume, or nullptr when the geometry is not raidz.
std::shared_ptr<VirtualVolume> assembleZfsRaidzVolume(
    std::vector<std::shared_ptr<DiskReader>> children,
    std::vector<uint64_t> partStarts, const ZfsRaidzGeometry& geom);

// Open pipe-separated evidence images as a raidz set, members in stripe
// order with the "missing" token for degraded children. Returns nullptr
// with err set when the geometry cannot be probed or too many children
// are absent for the parity level.
std::shared_ptr<VirtualVolume> assembleZfsRaidzFromEvidencePaths(
    const std::vector<std::string>& paths, std::string& err);

// Multi-vdev striped/concat ZFS pool volume: maps top-level vdevs (0..K-1) into
// non-overlapping sector-aligned address windows so scanZfsAt and recovery_engine
// both resolve DVAs across all vdevs cleanly.
class ZfsPoolVolume : public VirtualVolume {
public:
    ZfsPoolVolume(std::vector<std::shared_ptr<DiskReader>> readers,
                  std::vector<uint64_t> vdevIds,
                  std::vector<uint64_t> partStarts);
    std::vector<uint8_t> read(size_t offset, size_t length) const override;
    uint64_t capacity() const override { return totalCapacity_; }
    std::string resumeKey() const override { return "zfs-pool"; }

    const std::vector<ZfsVdevSource>& vdevSources() const { return sources_; }
    uint64_t vdevLinearBase(uint64_t vdevId) const;
    uint64_t primaryPartSize() const { return primaryPartSize_; }

private:
    std::vector<std::shared_ptr<DiskReader>> owned_;
    std::vector<ZfsVdevSource> sources_;
    std::vector<uint64_t> linearBases_;
    std::vector<uint64_t> vdevSizes_;
    uint64_t primaryPartSize_ = 0;
    uint64_t totalCapacity_ = 0;
};

// Assemble either a RAID-Z vdev (preferred when labels declare raidz) or a
// multi-vdev striped/concat ZfsPoolVolume from pipe-separated evidence images.
std::shared_ptr<VirtualVolume> assembleZfsPoolFromEvidencePaths(
    const std::vector<std::string>& paths, std::string& err);

// RAID-Z scan-coordinator entry mirroring scanZfsAt.
bool scanZfsRaidzAt(const ZfsRaidzSources& src,
                    std::function<void(const FileRecord&)> callback,
                    std::atomic<bool>* isRunning, uint64_t partitionSizeBytes);

// Scan-coordinator entry: walk the pool and emit FileRecords (live and
// older-TXG deleted). Callback shape matches FileSystemParser.
bool scanZfsAt(DiskReader& reader,
               std::function<void(const FileRecord&)> callback,
               std::atomic<bool>* isRunning, uint64_t partitionOffsetBytes,
               uint64_t partitionSizeBytes);

// Lower-level object reader exposed for tests.
class ZfsObjects {
public:
    ZfsObjects(DiskReader& reader, uint64_t partStart)
        : reader_(reader), partStart_(partStart) {
        vdevs_.push_back({0, &reader, partStart});
    }
    ZfsObjects(std::vector<ZfsVdevSource> vdevs, const ZfsCryptoKey* cryptoKey = nullptr)
        : reader_(*vdevs.front().reader), partStart_(vdevs.front().partStart),
          vdevs_(std::move(vdevs)), cryptoKey_(cryptoKey) {}
    // Read the block a blkptr points at; decompressed to lsize. First
    // readable DVA wins. Sets checksumOk=false when the checksum mismatches.
    bool readBlock(const Blkptr& bp, std::vector<uint8_t>& out, bool* checksumOk = nullptr) const;
    // Read object `obj` of an objset whose meta dnode sits at the start of
    // `metaRoot` (the objset_phys block). objsetType: 1=mos 2=zpl (os_type)
    bool readObjsetDnode(const uint8_t* objsetBlock, size_t len, uint64_t obj,
                         std::vector<uint8_t>& dnodeOut) const;
private:
    DiskReader& reader_;
    uint64_t partStart_;
    std::vector<ZfsVdevSource> vdevs_;
    const ZfsCryptoKey* cryptoKey_ = nullptr;
};

} // namespace zfs
} // namespace byteback
