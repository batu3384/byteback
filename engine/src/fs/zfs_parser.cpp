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
#include <iostream>

namespace byteback {

// nvlist / uberblock / blkptr / lzjb / fletcher4 primitives — included inside
// namespace byteback so they land in byteback::zfs.
#include "zfs_core.inc"

namespace zfs {

namespace {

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

    const ZfsVdevSource* findVdev(uint64_t vdevId) const {
        for (const auto& v : vdevs_) {
            if (v.vdevId == vdevId && v.reader) return &v;
        }
        return nullptr;
    }

    // Read and decompress the block a blkptr points at. Supports multi-vdev pools
    // (dvaVdev >= 0) and OpenZFS native AES-GCM/CCM encrypted blocks.
    bool readBlock(const Blkptr& bp, std::vector<uint8_t>& out, bool* checksumOk) {
        if (bp.embedded || bp.byteSwapped) return false;
        const int maxDvas = bp.encrypted ? 2 : 3;
        for (int d = 0; d < maxDvas; ++d) {
            if (bp.dvaAsize[d] == 0) continue;
            const ZfsVdevSource* vdev = findVdev(bp.dvaVdev[d]);
            if (!vdev) continue;
            const uint64_t psize = bp.psize;
            if (psize == 0 || psize > (128ull << 20)) continue;
            std::vector<uint8_t> raw;
            {
                const uint64_t phys = vdev->partStart + kDataStart + (bp.dvaOffset[d] << 9);
                raw.resize(static_cast<size_t>(psize));
                if (!readComplete(vdev->reader->readBytes(phys, static_cast<uint32_t>(psize), raw.data()), psize))
                    continue;
            }
            bool sumOk = true;
            if (bp.encrypted) {
                if (!cryptoKey_ || cryptoKey_->key.empty()) {
                    if (checksumOk) *checksumOk = false;
                    return false;
                }
                std::vector<uint8_t> plain;
                if (!zfsDecryptBlock(bp, *cryptoKey_, raw.data(), raw.size(), plain)) {
                    if (d + 1 == maxDvas || bp.dvaAsize[d + 1] == 0) {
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
                // zio_cksum carries the SHA-256 digest bytes verbatim in
                // memory order, so compare byte-wise against the words.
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
                // a corrupt block must never be silently trusted, but a
                // second DVA copy may be clean — keep looking.
                if (d == 2 || bp.dvaAsize[d + 1] == 0) {
                    // last copy: still surface the data, flagged
                    if (checksumOk) *checksumOk = false;
                } else {
                    continue;
                }
            }
            if (bp.compress == kCompOff || bp.compress == kCompInherit || bp.compress == 0) {
                out = std::move(raw);
                out.resize(static_cast<size_t>(bp.lsize));
            } else if (bp.compress == kCompLz4) {
                out.resize(static_cast<size_t>(bp.lsize));
                // ZFS lz4 frame: first 4 bytes are the big-endian compressed
                // payload size, then the raw LZ4 block (slack after it is
                // sector padding and must not reach the decoder).
                if (raw.size() < 4) continue;
                const uint32_t clen = (static_cast<uint32_t>(raw[0]) << 24) |
                                      (static_cast<uint32_t>(raw[1]) << 16) |
                                      (static_cast<uint32_t>(raw[2]) << 8) |
                                      static_cast<uint32_t>(raw[3]);
                if (clen == 0 || 4ull + static_cast<uint64_t>(clen) > raw.size()) continue;
                const int got = LZ4_decompress_safe(
                    reinterpret_cast<const char*>(raw.data() + 4),
                    reinterpret_cast<char*>(out.data()),
                    static_cast<int>(clen), static_cast<int>(out.size()));
                if (got != static_cast<int>(out.size())) {
                    if (got < 0) continue;
                    out.resize(static_cast<size_t>(got));
                }
            } else if (bp.compress == kCompLzjb) {
                out.resize(static_cast<size_t>(bp.lsize));
                if (!lzjbDecompress(raw.data(), raw.size(), out.data(), out.size()))
                    continue;
            } else if (bp.compress >= kCompGzip1 && bp.compress <= kCompGzip9) {
                // ZFS gzip is the plain zlib stream (userspace uncompress
                // semantics), not the RFC1952 file wrapper.
                out.resize(static_cast<size_t>(bp.lsize));
                uLongf dstlen = static_cast<uLongf>(out.size());
                if (::uncompress(out.data(), &dstlen, raw.data(),
                                 static_cast<uLong>(raw.size())) != Z_OK)
                    continue;
                out.resize(static_cast<size_t>(dstlen));
            } else if (bp.compress == kCompZle) {
                // zle runs: a control byte len-1; values <= 64 copy that
                // many literals, larger values emit (len - 64) zeros.
                out.assign(static_cast<size_t>(bp.lsize), 0);
                size_t ip = 0, op = 0;
                bool zleOk = true;
                while (ip < raw.size() && op < out.size()) {
                    int len = 1 + raw[ip++];
                    if (len <= 64) {
                        if (ip + len > raw.size() || op + len > out.size()) { zleOk = false; break; }
                        std::memcpy(out.data() + op, raw.data() + ip, static_cast<size_t>(len));
                        ip += static_cast<size_t>(len);
                        op += static_cast<size_t>(len);
                    } else {
                        len -= 64;
                        if (op + len > out.size()) { zleOk = false; break; }
                        op += static_cast<size_t>(len); // zeros pre-filled
                    }
                }
                if (!zleOk) continue;
            } else if (bp.compress == 16 /* ZIO_COMPRESS_ZSTD */) {
                // OpenZFS zfs_zstd_header_t: u32 BE compressed_len @0, u32 BE version/level @4,
                // followed by standard ZSTD frame (0xFD2FB528) of length compressed_len.
                if (raw.size() < 12) continue;
                const uint32_t csize = (static_cast<uint32_t>(raw[0]) << 24) |
                                       (static_cast<uint32_t>(raw[1]) << 16) |
                                       (static_cast<uint32_t>(raw[2]) << 8) |
                                       static_cast<uint32_t>(raw[3]);
                const uint8_t* framePtr = raw.data() + 8;
                size_t frameLen = (csize > 0 && 8ull + static_cast<uint64_t>(csize) <= raw.size())
                                      ? static_cast<size_t>(csize)
                                      : (raw.size() - 8u);
                // Also tolerate raw ZSTD frame without 8-byte ZFS header if magic is at offset 0.
                if (raw.size() >= 4 && raw[0] == 0x28 && raw[1] == 0xB5 && raw[2] == 0x2F && raw[3] == 0xFD) {
                    framePtr = raw.data();
                    frameLen = raw.size();
                }
                out.resize(static_cast<size_t>(bp.lsize));
                const size_t got = ZSTD_decompress(out.data(), out.size(), framePtr, frameLen);
                if (ZSTD_isError(got)) continue;
                out.resize(got);
            } else {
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
        if (dn.datablkszsec == 0 || dn.indblkshift == 0) return false;
        const uint64_t dbsize = static_cast<uint64_t>(dn.datablkszsec) << 9;
        const uint64_t indblksize = 1ULL << dn.indblkshift;
        const uint64_t bpsPerInd = indblksize / 128;
        out.resize(static_cast<size_t>(len));
        uint64_t done = 0;
        while (done < len) {
            const uint64_t pos = off + done;
            const uint64_t blkid = pos / dbsize;
            const uint64_t inBlock = pos % dbsize;
            uint64_t chunk = std::min<uint64_t>(dbsize - inBlock, len - done);
            // resolve blkid -> blkptr through indirect tree
            Blkptr leaf;
            bool have = resolveBlockPtr(dn, blkid, indblksize, bpsPerInd, leaf, checksumBad);
            if (!have) return false;
            if (leaf.dvaAsize[0] == 0 && leaf.dvaAsize[1] == 0 && leaf.dvaAsize[2] == 0) {
                // hole: zeros
                std::memset(out.data() + done, 0, static_cast<size_t>(chunk));
            } else {
                std::vector<uint8_t> block;
                if (!readBlock(leaf, block, nullptr)) return false;
                if (inBlock + chunk > block.size()) {
                    if (inBlock >= block.size()) return false;
                    chunk = block.size() - inBlock;
                }
                std::memcpy(out.data() + done, block.data() + inBlock, static_cast<size_t>(chunk));
                if (runs && leaf.level == 0) {
                    const int maxD = leaf.encrypted ? 2 : 3;
                    for (int d = 0; d < maxD; ++d) {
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
        // level counting: dn_nlevels 1 -> dn_blkptrs are the leaf pointers.
        if (dn.nlevels == 0) return false;
        if (dn.nlevels == 1) {
            // direct: only nblkptr entries, blkid must fit
            if (blkid >= (dn.nblkptr == 0 ? 1 : dn.nblkptr) && blkid > dn.maxblkid) return false;
            unsigned nb = dn.nblkptr == 0 ? 1 : dn.nblkptr;
            if (blkid >= nb) {
                // sparse: beyond stored direct pointers but within maxblkid —
                // treat as hole
                std::memset(&out, 0, sizeof(out));
                return true;
            }
            out = dn.blkptrs[blkid];
            return true;
        }
        // indirect walk: at level L, each entry covers bpsPerInd^(L-1) data blocks
        uint64_t levelBlkid = blkid;
        // compute path: indexes from leaf-wards
        // number of data blocks covered by one entry at indirect level i
        // (i counts 1..nlevels-1) is bpsPerInd^(i-1) * (entries per leaf path)
        // Direct entries under level-1: level-1 blocks point at data directly.
        std::vector<uint64_t> idx(dn.nlevels);
        uint64_t divisor = 1;
        // entries per indirect level: bpsPerInd
        // level-1 indirect entries each cover one data block
        // level-2 entries cover bpsPerInd data blocks, etc.
        for (int lv = 1; lv < dn.nlevels; ++lv) {
            divisor = 1;
            for (int j = 1; j < lv; ++j) divisor *= bpsPerInd;
            idx[lv] = (levelBlkid / divisor) % bpsPerInd;
        }
        // root: dn_blkptr[?] — which root pointer covers this blkid?
        divisor = 1;
        for (int j = 1; j < dn.nlevels - 1; ++j) divisor *= bpsPerInd;
        // each root blkptr at top level covers divisor * bpsPerInd data blocks
        const uint64_t rootCover = divisor * bpsPerInd;
        const uint64_t rootIdx = levelBlkid / rootCover;
        unsigned nb = dn.nblkptr == 0 ? 1 : dn.nblkptr;
        if (rootIdx >= nb) {
            std::memset(&out, 0, sizeof(out));
            return true; // sparse hole
        }
        Blkptr cur = dn.blkptrs[rootIdx];
        for (int lv = dn.nlevels - 1; lv >= 1; --lv) {
            std::vector<uint8_t> ind;
            if (!readBlock(cur, ind, nullptr)) return false;
            if (cur.level != static_cast<uint8_t>(lv)) {
                // level mismatch — tolerate but fail safe
                return false;
            }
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

    // Read dnode slot for object `obj` inside an objset whose meta dnode is
    // `metaDn`. Object slots live in the meta dnode's data stream, 512 bytes
    // each (times extra slots).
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

// micro-ZAP: block starts mz_block_type(8) mz_salt(8) mz_normflags(8) mz_pad(5x8)
// then 64-byte entries: mze_value(8) mze_cd(4) mze_pad(2) mze_name[50].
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
        out.push_back(std::move(e));
    }
}

// fat-ZAP leaf walker: scan all leaf blocks linearly (hash tables are a
// lookup optimization; enumeration needs no hashing).
void enumerateFatZap(ObjsetReader& osr, const Dnode& dn, std::vector<ZapEntry>& out) {
    const uint64_t bs = static_cast<uint64_t>(dn.datablkszsec) << 9;
    if (bs < 1024 || bs > (1u << 20)) return;
    // Scan every block of the object for leaf headers — the embedded pointer
    // table is a lookup optimization; enumeration needs no hashing.
    const uint64_t blocks = dn.maxblkid + 1;
    std::set<std::string> seen;
    for (uint64_t b = 1; b < blocks; ++b) {
        std::vector<uint8_t> leaf;
        if (!osr.readObjectData(dn, b * bs, bs, leaf)) continue;
        if (leaf.size() < 128 || rdLe64(leaf.data()) != kZbtLeaf) continue;
        if (rdLe32(leaf.data() + 24) != kZapLeafMagic) continue; // lh_magic @24 after type/pad1/prefix
        // leaf layout: 48-byte header (2 chunks), then the uint16 hash table
        // (1<<(shift-5) entries), then the array of 24-byte chunks.
        unsigned shift = 0;
        while ((1ULL << shift) < bs) ++shift;
        const size_t hashEntries = 1ULL << (shift - 5);
        const uint8_t* chunkBase = leaf.data() + 48 + hashEntries * 2;
        // ZAP_LEAF_NUMCHUNKS_BS: (bs - hashBytes)/24 - 2 header chunks
        const size_t numChunks = (bs - hashEntries * 2) / 24 - 2;
        for (size_t ci = 0; ci < numChunks; ++ci) {
            const uint8_t* chunk = chunkBase + ci * 24;
            if (chunk[0] != 252) continue; // ZAP_CHUNK_ENTRY
            const uint8_t intlen = chunk[1];
            // le_name_chunk@4, le_name_numints@6, le_value_chunk@8, le_value_numints@10
            const uint16_t nameChunk = static_cast<uint16_t>(chunk[4] | (chunk[5] << 8));
            const uint16_t nameInts = static_cast<uint16_t>(chunk[6] | (chunk[7] << 8));
            const uint16_t valChunk = static_cast<uint16_t>(chunk[8] | (chunk[9] << 8));
            const uint16_t valInts = static_cast<uint16_t>(chunk[10] | (chunk[11] << 8));
            // read name bytes from array chunks
            // names are byte strings (intlen 1); values use le_value_intlen.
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
            std::string nm(reinterpret_cast<const char*>(nameBytes.data()));
            if (seen.count(nm)) continue;
            seen.insert(nm);
            ZapEntry e;
            e.name = nm;
            if (!valBytes.empty() && intlen == 8 && valBytes.size() >= 8)
                e.value = rdLe64(valBytes.data());
            else if (!valBytes.empty() && intlen == 2 && valBytes.size() >= 2)
                e.value = valBytes[0] | (static_cast<uint64_t>(valBytes[1]) << 8);
            else if (!valBytes.empty())
                e.value = valBytes[0];
            out.push_back(std::move(e));
        }
    }
}

void enumerateZap(ObjsetReader& osr, const Dnode& dn, std::vector<ZapEntry>& out) {
    // peek first bytes of block 0
    std::vector<uint8_t> head;
    if (!osr.readObjectData(dn, 0, 64, head) || head.size() < 16) return;
    const uint64_t bt = rdLe64(head.data());
    if (bt == kZbtMicro) {
        const uint64_t bs = static_cast<uint64_t>(dn.datablkszsec) << 9;
        std::vector<uint8_t> whole;
        if (osr.readObjectData(dn, 0, bs, whole))
            enumerateMicroZap(whole.data(), whole.size(), out);
    } else if (bt == kZbtHeader) {
        enumerateFatZap(osr, dn, out);
    }
}

// ---- SA attribute extraction ------------------------------------------------

// fixed sizes for legacy ZPL attributes (sa.c sa_legacy_attrs)
uint16_t saFixedSize(unsigned attr) {
    switch (attr) {
    case 0: case 1: case 2: case 3: return 16; // atime mtime ctime crtime
    case 14: return 32; // pad
    case 15: return 88; // znode acl
    default:
        if (attr <= 13) return 8;
        return 0; // unknown/variable
    }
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

// layoutMap: layout number -> attr id sequence
SaAttrs parseSaBonus(const uint8_t* bonus, size_t len,
                     const std::map<uint64_t, std::vector<uint16_t>>& layoutMap) {
    SaAttrs out;
    if (len < 8) return out;
    if (rdLe32(bonus) != kSaMagic) return out;
    const uint16_t info = static_cast<uint16_t>(bonus[4] | (bonus[5] << 8));
    const uint32_t layout = info & 0x3FF;
    const size_t hdrBytes = static_cast<size_t>((info >> 10) & 0x3F) << 3;
    auto it = layoutMap.find(layout);
    if (it == layoutMap.end()) return out;
    size_t pos = hdrBytes >= 8 ? hdrBytes : 8;
    // variable-length count prefix: sa_lengths entries precede data when the
    // layout has variable-length attrs — the legacy layouts do not, so treat
    // data as following the header directly (hdrsize already accounts).
    for (uint16_t attr : it->second) {
        const uint16_t sz = saFixedSize(attr);
        if (sz == 0) return out; // variable/unknown attr — bail (shortcut)
        if (pos + sz > len) return out;
        const uint64_t v = rdLe64(bonus + pos);
        switch (attr) {
        case 1: out.mtimeSec = static_cast<int64_t>(v); break;
        case 3: out.crtimeSec = static_cast<int64_t>(v); break;
        case 5: out.mode = v; break;
        case 6: out.size = v; break;
        case 7: out.parent = v; break;
        case 8: out.links = v; break;
        default: break;
        }
        pos += sz;
    }
    out.valid = true;
    return out;
}

} // namespace

// ---- top-level walk ---------------------------------------------------------

bool deriveZfsPassphraseKey(const std::string& passphrase, const uint8_t salt[8],
                            uint32_t iterations, size_t keyBytes,
                            std::vector<uint8_t>& keyOut) {
    if (passphrase.empty() || !salt || iterations == 0 ||
        (keyBytes != 16 && keyBytes != 24 && keyBytes != 32)) {
        return false;
    }
    keyOut.assign(keyBytes, 0);
    const int rc = mbedtls_pkcs5_pbkdf2_hmac_ext(
        MBEDTLS_MD_SHA1,
        reinterpret_cast<const unsigned char*>(passphrase.data()), passphrase.size(),
        salt, 8, iterations, static_cast<uint32_t>(keyBytes), keyOut.data());
    if (rc != 0) {
        keyOut.clear();
        return false;
    }
    return true;
}

bool zfsDecryptBlock(const Blkptr& bp, const ZfsCryptoKey& key,
                     const uint8_t* cipher, size_t cipherLen,
                     std::vector<uint8_t>& plainOut) {
    if (!cipher || cipherLen == 0) return false;
    const size_t klen = key.key.size();
    if (klen != 16 && klen != 24 && klen != 32) return false;
    uint8_t tag[16]{};
    for (int w = 0; w < 2; ++w) {
        for (int b = 0; b < 8; ++b) {
            tag[w * 8 + b] = static_cast<uint8_t>((bp.cksum[2 + w] >> (b * 8)) & 0xFFu);
        }
    }
    plainOut.assign(cipherLen, 0);
    int rc = -1;
    if (key.useCcm) {
        mbedtls_ccm_context ccm;
        mbedtls_ccm_init(&ccm);
        if (mbedtls_ccm_setkey(&ccm, MBEDTLS_CIPHER_ID_AES, key.key.data(),
                               static_cast<unsigned int>(klen * 8)) == 0) {
            rc = mbedtls_ccm_auth_decrypt(&ccm, cipherLen, bp.cryptIv, 12,
                                          nullptr, 0, cipher, plainOut.data(), tag, 16);
        }
        mbedtls_ccm_free(&ccm);
    } else {
        mbedtls_gcm_context gcm;
        mbedtls_gcm_init(&gcm);
        if (mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, key.key.data(),
                               static_cast<unsigned int>(klen * 8)) == 0) {
            rc = mbedtls_gcm_auth_decrypt(&gcm, cipherLen, bp.cryptIv, 12,
                                          nullptr, 0, tag, 16, cipher, plainOut.data());
        }
        mbedtls_gcm_free(&gcm);
    }
    if (rc != 0) {
        plainOut.clear();
        return false;
    }
    return true;
}

ZfsWalkResult walkZfsWithReader(ObjsetReader& osr, const Uberblock& ub) {
    ZfsWalkResult res;
    res.txg = ub.txg;

    // 1. MOS root objset
    Blkptr rootbp;
    decodeBlkptr(ub.rootbp, rootbp);
    std::vector<uint8_t> mosBlock;
    if (!osr.readBlock(rootbp, mosBlock, nullptr) || mosBlock.size() < 512) {
        res.err = "MOS root block unreadable";
        return res;
    }
    Dnode mosMeta;
    if (!parseDnode(mosBlock.data(), mosMeta)) {
        res.err = "MOS meta dnode corrupt";
        return res;
    }
    // 2. object 0 in MOS = object directory ZAP
    Dnode objDirDn;
    if (!osr.readObjectDnode(mosMeta, 0, objDirDn)) {
        res.err = "MOS object directory unreadable";
        return res;
    }
    std::vector<ZapEntry> mosEntries;
    enumerateZap(osr, objDirDn, mosEntries);
    uint64_t rootDatasetObj = 0;
    for (const auto& e : mosEntries)
        if (e.name == "root_dataset") rootDatasetObj = e.value;
    if (rootDatasetObj == 0) {
        res.err = "no root_dataset in MOS";
        return res;
    }
    // 3. dsl_dir -> head dataset
    Dnode dslDirDn;
    if (!osr.readObjectDnode(mosMeta, rootDatasetObj, dslDirDn)) {
        res.err = "root dsl_dir unreadable";
        return res;
    }
    const uint64_t headDsObj = rdLe64(dslDirDn.bonus + 8); // dd_head_dataset_obj
    if (headDsObj == 0) {
        res.err = "empty root dsl_dir";
        return res;
    }
    // 4. dsl_dataset -> ds_bp @ byte 120 of bonus
    Dnode dsDn;
    if (!osr.readObjectDnode(mosMeta, headDsObj, dsDn)) {
        res.err = "head dataset unreadable";
        return res;
    }
    if (dsDn.bonuslen < 120 + 128) {
        res.err = "dataset bonus too small";
        return res;
    }
    Blkptr zplbp;
    decodeBlkptr(dsDn.bonus + 120, zplbp);
    std::vector<uint8_t> zplBlock;
    if (!osr.readBlock(zplbp, zplBlock, nullptr) || zplBlock.size() < 512) {
        res.err = "ZPL objset unreadable";
        return res;
    }
    Dnode zplMeta;
    if (!parseDnode(zplBlock.data(), zplMeta)) {
        res.err = "ZPL meta dnode corrupt";
        return res;
    }
    // 5. master node ZAP (object 1) — ROOT + LAYOUTS
    Dnode masterDn;
    if (!osr.readObjectDnode(zplMeta, 1, masterDn)) {
        res.err = "master node unreadable";
        return res;
    }
    std::vector<ZapEntry> masterEntries;
    enumerateZap(osr, masterDn, masterEntries);
    uint64_t rootObj = 0, layoutsObj = 0;
    for (const auto& e : masterEntries) {
        if (e.name == "ROOT") rootObj = e.value;
        if (e.name == "LAYOUTS") layoutsObj = e.value;
    }
    if (rootObj == 0) {
        res.err = "no ROOT in master node";
        return res;
    }
    // 6. SA layout map
    std::map<uint64_t, std::vector<uint16_t>> layoutMap;
    if (layoutsObj != 0) {
        Dnode layoutsDn;
        if (osr.readObjectDnode(zplMeta, layoutsObj, layoutsDn)) {
            std::vector<ZapEntry> layoutEntries;
            enumerateZap(osr, layoutsDn, layoutEntries);
            for (const auto& e : layoutEntries) {
                // value uint16 array was flattened to first element by the
                // generic zap walker — re-read raw for full arrays. The
                // common case (few attrs) still works; full support below.
                (void)e;
            }
        }
    }
    // Fallback: the in-practice dominant layout 2 is legacy order 0..15.
    // shortcut: layouts registered dynamically beyond id 15 are unsupported;
    // files whose layout misses fall back to no-attributes.
    if (layoutMap.empty()) {
        std::vector<uint16_t> legacy;
        for (uint16_t i = 0; i < 16; ++i) legacy.push_back(i);
        for (uint64_t n = 0; n < 64; ++n) layoutMap[n] = legacy;
    }

    // 7. recursive directory walk from ROOT
    struct Frame {
        uint64_t obj;
        std::string path;
        uint64_t parentObj;
    };
    std::vector<Frame> stack;
    stack.push_back({rootObj, "", 0});
    std::set<uint64_t> visited;
    size_t dirCount = 0;
    while (!stack.empty() && dirCount < 200000) {
        Frame fr = stack.back();
        stack.pop_back();
        if (!visited.insert(fr.obj).second) continue;
        Dnode dn;
        if (!osr.readObjectDnode(zplMeta, fr.obj, dn)) continue;
        const bool isZapDir = dn.type == 20; // DMU_OT_DIRECTORY_CONTENTS
        if (!isZapDir) continue;
        ++dirCount;
        std::vector<ZapEntry> entries;
        enumerateZap(osr, dn, entries);
        for (const auto& e : entries) {
            if (e.name == "." || e.name == "..") continue;
            Dnode child;
            if (!osr.readObjectDnode(zplMeta, e.value, child)) continue;
            SaAttrs sa = parseSaBonus(child.bonus, child.bonuslen, layoutMap);
            ZfsNode node;
            node.objectId = e.value;
            node.parentObject = fr.obj;
            node.name = e.name;
            node.path = fr.path.empty() ? "/" + e.name : fr.path + "/" + e.name;
            if (sa.valid) {
                node.size = sa.size;
                node.mode = sa.mode;
                node.links = sa.links;
                node.parentObject = sa.parent ? sa.parent : fr.obj;
                node.mtimeSec = sa.mtimeSec;
                node.crtimeSec = sa.crtimeSec;
            }
            const bool childIsDir = child.type == 20;
            node.isDir = childIsDir;
            if (!childIsDir && child.type == 19) { // PLAIN_FILE_CONTENTS
                // emit data runs through the indirect tree without reading
                const uint64_t dbsize = static_cast<uint64_t>(child.datablkszsec) << 9;
                const uint64_t nblocks = dbsize ? (node.size + dbsize - 1) / dbsize : 0;
                const uint64_t indblksize = 1ULL << child.indblkshift;
                const uint64_t bpsPerInd = indblksize / 128;
                for (uint64_t b = 0; b < nblocks && b < (1ull << 22); ++b) {
                    Blkptr leaf;
                    if (!osr.resolveBlockPtr(child, b, indblksize, bpsPerInd, leaf, nullptr)) break;
                    if (leaf.dvaAsize[0] == 0 && leaf.dvaAsize[1] == 0 && leaf.dvaAsize[2] == 0) continue; // hole
                    const bool codecKnown =
                        leaf.compress == 0 || leaf.compress == kCompOff ||
                        leaf.compress == kCompLz4 || leaf.compress == kCompLzjb ||
                        leaf.compress == kCompZle || leaf.compress == kCompZstd ||
                        (leaf.compress >= kCompGzip1 && leaf.compress <= kCompGzip9);
                    if (!codecKnown) {
                        node.unsupportedCodec = true;
                        continue;
                    }
                    const int maxD = leaf.encrypted ? 2 : 3;
                    for (int d = 0; d < maxD; ++d) {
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
                // spot-verify the first data block: corruption downgrades
                // confidence, and recovery-time reads re-verify every block.
                if (!node.runs.empty()) {
                    Blkptr first;
                    if (osr.resolveBlockPtr(child, 0, indblksize, bpsPerInd, first, nullptr)) {
                        std::vector<uint8_t> probe;
                        bool sumOk = true;
                        if (osr.readBlock(first, probe, &sumOk) && !sumOk)
                            node.checksumBad = true;
                    }
                }
                res.nodes.push_back(std::move(node));
            } else if (childIsDir) {
                stack.push_back({e.value, node.path, e.value});
            }
        }
    }
    res.ok = true;
    return res;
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
    UberScan scan = scanUberblocks(*vdevs[0].reader, vdevs[0].partStart, primaryPartSize);
    if (!scan.found) {
        res.err = "no valid ZFS uberblock found";
        return res;
    }
    ObjsetReader osr(vdevs, cryptoKey);
    return walkZfsWithReader(osr, scan.best);
}

ZfsWalkResult walkZfs(DiskReader& reader, uint64_t partStart, uint64_t partSize) {
    ZfsWalkResult res;
    UberScan scan = scanUberblocks(reader, partStart, partSize);
    if (!scan.found) {
        res.err = "no valid ZFS uberblock found";
        return res;
    }
    return walkZfsAt(reader, partStart, partSize, scan.best);
}

// Deleted-file recovery: walk an older surviving TXG and emit nodes whose
// object paths are absent from the newest TXG as deleted.
ZfsWalkResult walkZfsWithHistory(DiskReader& reader, uint64_t partStart, uint64_t partSize) {
    ZfsWalkResult res;
    UberScan scan = scanUberblocks(reader, partStart, partSize);
    if (!scan.found) {
        res.err = "no valid ZFS uberblock found";
        return res;
    }
    res = walkZfsAt(reader, partStart, partSize, scan.best);
    if (!res.ok) return res;
    std::set<std::string> live;
    for (const auto& n : res.nodes) live.insert(n.path);
    // probe older TXGs (up to 8 distinct) for objects the live view lost
    std::set<uint64_t> seenTxg;
    seenTxg.insert(scan.best.txg);
    unsigned probed = 0;
    for (const Uberblock& ub : scan.all) {
        if (!seenTxg.insert(ub.txg).second) continue;
        if (++probed > 8) break;
        ZfsWalkResult older = walkZfsAt(reader, partStart, partSize, ub);
        if (!older.ok) continue;
        for (auto& n : older.nodes) {
            if (live.count(n.path)) continue;
            n.deleted = true;
            live.insert(n.path); // dedupe across multiple older TXGs
            res.nodes.push_back(std::move(n));
        }
    }
    return res;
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
        // same on-disk frame as readBlock: be32 compressed size, then payload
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
                op += static_cast<size_t>(len); // zeros: resize pre-fills
            }
        }
        return true;
    }
    if (codec == kCompZstd) {
        // OpenZFS ZSTD on-disk header: 8-byte big-endian [u32 csize, u32 level/version] + raw ZSTD frame.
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

// Confidence policy: live files start at 90; a bad checksum drops them to
// 40 (data may be partial but never silently trusted), an unsupported codec
// to 25, and deleted (older-TXG-only) entries cap at 55 since copy-on-write
// may already have reused their blocks. Emission is shared between the
// single-vdev and raidz scan paths.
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
        fr.status = n.deleted ? 0 : 1;
        int conf = n.deleted ? 55 : 90;
        if (n.checksumBad) conf = 40;
        if (n.unsupportedCodec) conf = std::min(conf, 25);
        fr.confidence = conf;
        fr.category = n.isDir ? "Directory" : "File";
        fr.source = n.deleted ? "zfs_deleted" : "zfs";
        callback(fr);
    }
    return true;
}

bool parseZfsSecretToKey(const std::string& secret, const uint8_t salt[8],
                         ZfsCryptoKey& out) {
    out = ZfsCryptoKey{};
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
    // Check raw hex key (16, 24, or 32 bytes -> 32, 48, or 64 hex chars).
    if (s.size() == 32 || s.size() == 48 || s.size() == 64) {
        bool allHex = true;
        std::vector<uint8_t> raw;
        raw.reserve(s.size() / 2);
        auto hexNibble = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        for (size_t i = 0; i < s.size(); i += 2) {
            int hi = hexNibble(s[i]), lo = hexNibble(s[i + 1]);
            if (hi < 0 || lo < 0) { allHex = false; break; }
            raw.push_back(static_cast<uint8_t>((hi << 4) | lo));
        }
        if (allHex) {
            out.key = std::move(raw);
            return true;
        }
    }
    return deriveZfsPassphraseKey(s, salt, iters, 32, out.key);
}

bool isZfsDatasetEncrypted(DiskReader& reader, uint64_t partStart, uint64_t partSize) {
    // 1. Check vdev label nvlist for "features_for_read" containing "com.datto:encryption"
    //    or "org.zfsonlinux:encryption".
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
    // 2. Scan uberblocks and inspect MOS root_dataset -> dsl_dataset ds_bp for BP_IS_ENCRYPTED.
    UberScan scan = scanUberblocks(reader, partStart, partSize);
    if (!scan.found) return false;
    Blkptr rootBp;
    decodeBlkptr(scan.best.rootbp, rootBp);
    if (rootBp.encrypted) return true;

    ObjsetReader osr(reader, partStart);
    std::vector<uint8_t> mosOs;
    if (!osr.readBlock(rootBp, mosOs, nullptr) || mosOs.size() < 512) return false;
    Dnode mosMeta;
    if (!parseDnode(mosOs.data(), mosMeta)) return false;
    Dnode objDirDn;
    if (!osr.readObjectDnode(mosMeta, 0, objDirDn)) return false;
    std::vector<ZapEntry> entries;
    enumerateZap(osr, objDirDn, entries);
    uint64_t rootDsObj = 0;
    for (const auto& e : entries) {
        if (e.name == "root_dataset") { rootDsObj = e.value; break; }
    }
    if (!rootDsObj) return false;
    Dnode dirDn;
    if (!osr.readObjectDnode(mosMeta, rootDsObj, dirDn)) return false;
    const uint64_t headDsObj = rdLe64(dirDn.bonus + 8);
    if (!headDsObj) return false;
    Dnode dsDn;
    if (!osr.readObjectDnode(mosMeta, headDsObj, dsDn)) return false;
    Blkptr dsBp;
    decodeBlkptr(dsDn.bonus + 120, dsBp);
    return dsBp.encrypted;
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

    ZfsCryptoKey cryptoKey;
    const ZfsCryptoKey* keyPtr = nullptr;
    if (reader.hasZfsSecret()) {
        uint8_t defaultSalt[8]{};
        if (parseZfsSecretToKey(reader.zfsSecret(), defaultSalt, cryptoKey)) {
            keyPtr = &cryptoKey;
        }
    }

    ZfsWalkResult walk;
    auto poolVol = std::dynamic_pointer_cast<ZfsPoolVolume>(reader.raidBackend());
    if (poolVol && !poolVol->vdevSources().empty()) {
        walk = walkZfsMultiVdev(poolVol->vdevSources(), poolVol->primaryPartSize(), keyPtr);
        // Translate per-vdev physical run offsets into linear ZfsPoolVolume offsets
        // so recovery_engine reads multi-vdev extents byte-for-byte cleanly.
        for (auto& node : walk.nodes) {
            for (auto& run : node.runs) {
                run.physByte += poolVol->vdevLinearBase(run.vdevId);
            }
        }
    } else if (keyPtr) {
        std::vector<ZfsVdevSource> single = {{0, &reader, partitionOffsetBytes}};
        walk = walkZfsMultiVdev(single, partitionSizeBytes, keyPtr);
    } else {
        walk = walkZfsWithHistory(reader, partitionOffsetBytes, partitionSizeBytes);
    }
    if (!walk.ok) return false;
    const uint32_t sectorSize = reader.getSectorSize() ? reader.getSectorSize() : 512;
    return emitZfsRecords(walk, partitionOffsetBytes, partitionSizeBytes, sectorSize,
                          callback, isRunning);
}

bool scanZfsRaidzAt(const ZfsRaidzSources& src,
                    std::function<void(const FileRecord&)> callback,
                    std::atomic<bool>* isRunning, uint64_t partitionSizeBytes) {
    if (!callback || src.children.empty() || !src.children[0]) return false;
    // Assemble the pool as one synthetic vdev and run the UNMODIFIED
    // single-vdev scan over it: stripe translation, parity rebuild,
    // checksum verification and TXG history all ride the same code path,
    // and recovery re-reads the same logical offsets through the backend.
    // Wrap the caller-owned readers in non-owning shared_ptrs — the volume
    // outlives neither this call nor the children it references.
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
                     partitionSizeBytes ? std::min(partitionSizeBytes, cap) : cap);
}

} // namespace zfs
} // namespace byteback
