#pragma once

// Shared FileVault2 encrypted-container fixture: synthetic container+volume
// keybags encrypted with real PBKDF2-HMAC-SHA256 + RFC3394 KEK + AES-XTS-128
// extents. Used by test_apfs_crypto.cpp (engine chain) and test_api_scan.cpp
// (facade detection/unlock). All functions are inline — test-only code.

#include "fs/apfs_crypto.h"
#include "crypto/byteback_aes.h"
#include "crypto/byteback_aes_kwp.h"
#include "crypto/byteback_sha256.h"
#include "byteback_db.h"

#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace apfsfv2 {

using namespace byteback;

inline void w16(std::vector<uint8_t>& d, size_t off, uint16_t v) {
    d[off] = static_cast<uint8_t>(v & 0xFF);
    d[off + 1] = static_cast<uint8_t>(v >> 8);
}
inline void w32(std::vector<uint8_t>& d, size_t off, uint32_t v) {
    for (int i = 0; i < 4; ++i) d[off + i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFF);
}
inline void w64(std::vector<uint8_t>& d, size_t off, uint64_t v) {
    for (int i = 0; i < 8; ++i) d[off + i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFF);
}

inline std::vector<uint8_t> buildKeybag(char typeSel,
                                 const std::vector<std::pair<uint16_t, std::pair<const uint8_t*, std::vector<uint8_t>>>>& entries,
                                 uint32_t blockSize = 4096) {
    std::vector<uint8_t> blk(blockSize, 0);
    // obj_phys: checksum@0 skipped (fixture), oid@8, xid@16, type@24 LE
    w64(blk, 8, 99);
    w64(blk, 16, 7);
    w32(blk, 24, typeSel == 's' ? 0x6B657973u : 0x72656373u);
    // kb_locker @32: version u16=2, nkeys, nbytes
    std::vector<uint8_t> body;
    for (const auto& e : entries) {
        std::vector<uint8_t> hdr(24, 0);
        std::memcpy(hdr.data(), e.second.first, 16);
        hdr[16] = static_cast<uint8_t>(e.first & 0xFF);
        hdr[17] = static_cast<uint8_t>((e.first >> 8) & 0xFF);
        hdr[18] = static_cast<uint8_t>(e.second.second.size() & 0xFF);
        hdr[19] = static_cast<uint8_t>((e.second.second.size() >> 8) & 0xFF);
        body.insert(body.end(), hdr.begin(), hdr.end());
        body.insert(body.end(), e.second.second.begin(), e.second.second.end());
        while (body.size() % 16 != 0) body.push_back(0);
    }
    const uint32_t nbytes = static_cast<uint32_t>(16 + body.size());
    w16(blk, 32, 2);
    w16(blk, 34, static_cast<uint16_t>(entries.size()));
    w32(blk, 36, nbytes);
    std::memcpy(blk.data() + 32 + 16, body.data(), body.size());
    return blk;
}


// ---- FileVault2 e2e: encrypted container -> unlock -> scan -> recover -------

inline void apfsW32(std::vector<uint8_t>& d, size_t off, uint32_t v) {
    for (int i = 0; i < 4; ++i) d[off + i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFF);
}
inline void apfsW64(std::vector<uint8_t>& d, size_t off, uint64_t v) {
    for (int i = 0; i < 8; ++i) d[off + i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFF);
}

inline void xtsCryptSector(const uint8_t key32[32], uint64_t uno, uint8_t* sec, bool enc) {
    uint8_t tweak[16] = {};
    for (int i = 0; i < 8; ++i) tweak[i] = static_cast<uint8_t>(uno >> (8 * i));
    crypto::xtsAes128Crypt(key32, tweak, sec, sec, 512, enc);
}

inline void encryptApfsNodeInPlace(uint8_t* blk, uint32_t blockSize, uint64_t paddr, const uint8_t vek[32]) {
    uint64_t uno = paddr * (blockSize / 512);
    for (uint32_t k = 0; k + 512 <= blockSize; k += 512, ++uno)
        xtsCryptSector(vek, uno, blk + k, true);
}

constexpr uint32_t kBlk = 4096;

// Minimal encrypted APFS container:
//   block 0  NXSB (uuid, keylocker -> blocks 50+, fs_oid[0]=1)
//   block 1  APSB (ONEKEY, omap_oid=2, root_tree_oid=16, uuid, name)
//   block 2  volume omap leaf: oid 16 -> paddr 3 (plaintext; omaps never encrypted)
//   block 3  catalog btree leaf (ENCRYPTED): dir_rec+inode+extent for hello.txt
//   block 10 file payload (ENCRYPTED with crypto_id tweak)
//   blocks 50-51 container keybag (encrypted with container uuid)
//   blocks 52-53 volume keybag (encrypted with volume uuid)
struct EncContainer {
    std::vector<uint8_t> img;
    uint8_t containerUuid[16]{};
    uint8_t volumeUuid[16]{};
    uint8_t vek[32]{};
    std::vector<uint8_t> plaintext; // hello.txt content
    uint64_t cryptoId = 0;
    std::string password = "hunter2pass";
};

inline EncContainer buildEncryptedContainer() {
    EncContainer c;
    c.img.assign(64 * kBlk, 0);
    for (int i = 0; i < 16; ++i) {
        c.containerUuid[i] = static_cast<uint8_t>(0xC0 + i);
        c.volumeUuid[i] = static_cast<uint8_t>(0xA0 + i);
    }
    for (int i = 0; i < 32; ++i) c.vek[i] = static_cast<uint8_t>(i * 9 + 5);

    auto put = [&](uint64_t block, const std::vector<uint8_t>& data) {
        std::memcpy(c.img.data() + block * kBlk, data.data(), data.size());
    };

    // ---- NXSB ----
    {
        std::vector<uint8_t> nx(kBlk, 0);
        std::memcpy(nx.data() + 32, "NXSB", 4);
        apfsW32(nx, 36, kBlk);          // block size
        apfsW64(nx, 40, 64);            // block count
        std::memcpy(nx.data() + 72, c.containerUuid, 16);
        apfsW64(nx, 0xA0, 0);           // nx_omap_oid (unused: no container objects)
        apfsW64(nx, 184, 1);            // nx_fs_oid[0] = volume at block 1
        apfsW64(nx, 1296, 50);          // keybag base block
        apfsW64(nx, 1304, 2);           // keybag blocks
        put(0, nx);
    }

    // ---- APSB ----
    {
        std::vector<uint8_t> sb(kBlk, 0);
        std::memcpy(sb.data() + 32, "APSB", 4);
        apfsW64(sb, 0x80, 2);           // omap physical block
        apfsW64(sb, 0x88, 16);          // root tree virtual oid
        std::memcpy(sb.data() + 240, c.volumeUuid, 16);
        apfsW64(sb, 264, 0x8);          // APFS_FS_ONEKEY
        const char* nm = "Encrypted HD";
        std::memcpy(sb.data() + 0x240, nm, std::strlen(nm));
        put(1, sb);
    }

    // ---- volume omap leaf (plaintext) ----
    // fixed-KV btree leaf: one entry oid 16 -> {flags, size, paddr=3}
    {
        std::vector<uint8_t> om(kBlk, 0);
        apfsW32(om, 24, 3);             // obj type btree node
        om[32] = 0x07;                  // ROOT|LEAF|FIXED_KV
        om[33] = 0;
        // btn_level @34 = 0
        apfsW32(om, 36, 1);             // one key
        apfsW32(om, 0x2A, 4);           // table space len: 1 x kvoff(4)
        // TOC @56: kvoff {k=0, v=16}
        om[56] = 0; om[57] = 0;         // k offset 0
        om[58] = 16; om[59] = 0;        // v offset 16 (valsStart - 16)
        // key forward from keysStart = 56+4 = 60: omap_key.ok_oid = 16
        apfsW64(om, 60, 16);
        // value backward: valsStart = 4096 - 40 (root) = 4056; voff = 4056-16
        const size_t voff = 4056 - 16;
        apfsW32(om, voff + 0, 0);       // flags (plaintext object)
        apfsW32(om, voff + 4, kBlk);    // size
        apfsW64(om, voff + 8, 3);       // paddr 3
        put(2, om);
    }

    // ---- catalog btree leaf (will be encrypted) ----
    // entries: dir_rec(parent 2 -> inode 100 "hello.txt"), inode 100, extent
    {
        std::vector<uint8_t> cat(kBlk, 0);
        apfsW32(cat, 24, 3);            // btree node
        cat[32] = 0x03;                 // ROOT|LEAF (non-fixed KV)
        cat[33] = 0;
        apfsW32(cat, 36, 3);            // three keys
        apfsW32(cat, 0x2A, 3 * 8);      // table len: 3 x kvloc(8)

        const uint64_t valsStart = kBlk - 40; // root
        const size_t keysStart = 56 + 3 * 8;
        // keys laid forward from keysStart; values backward from valsStart.
        // key sizes: dir_rec = 8+4+9=21 -> pad; inode = 8; extent = 8+8=16
        const char* fname = "hello.txt";
        const uint32_t nameLen = 9;

        // --- key layout offsets (forward) ---
        const uint16_t kDir = 0;                    // dir_rec key
        const uint16_t kIno = 24;                   // inode key
        const uint16_t kExt = 32;                   // extent key
        // --- value layout offsets (backward distance from valsStart) ---
        const uint16_t vDirLen = 16;                // inode id + date
        const uint16_t vInoLen = 92;
        const uint16_t vExtLen = 24;

        // TOC entries
        auto toc = [&](int i, uint16_t ko, uint16_t kl, uint16_t vo, uint16_t vl) {
            const size_t e = 56 + i * 8;
            cat[e] = static_cast<uint8_t>(ko & 0xFF);
            cat[e + 1] = static_cast<uint8_t>(ko >> 8);
            cat[e + 2] = static_cast<uint8_t>(kl & 0xFF);
            cat[e + 3] = static_cast<uint8_t>(kl >> 8);
            cat[e + 4] = static_cast<uint8_t>(vo & 0xFF);
            cat[e + 5] = static_cast<uint8_t>(vo >> 8);
            cat[e + 6] = static_cast<uint8_t>(vl & 0xFF);
            cat[e + 7] = static_cast<uint8_t>(vl >> 8);
        };
        // sorted by j_key: type bits in high nibble — inode(3) < extent(8) < dir(9)
        // entries must be ordered by key for a real btree, but the walker does
        // not require ordering: emit dir/inode/extent in any slot order.
        toc(0, kDir, static_cast<uint16_t>(12 + nameLen), vDirLen, vDirLen);
        toc(1, kIno, 8, static_cast<uint16_t>(vDirLen + vInoLen), vInoLen);
        toc(2, kExt, 16, static_cast<uint16_t>(vDirLen + vInoLen + vExtLen), vExtLen);

        // dir_rec key: j_key(type 9, oid 2) + name_len u32 + name
        {
            const size_t k = keysStart + kDir;
            apfsW64(cat, k, (9ull << 60) | 2ull);
            apfsW32(cat, k + 8, nameLen);
            std::memcpy(cat.data() + k + 12, fname, nameLen);
        }
        // inode key: j_key(type 3, oid 100)
        {
            const size_t k = keysStart + kIno;
            apfsW64(cat, k, (3ull << 60) | 100ull);
        }
        // extent key: j_key(type 8, oid 100) + logical 0
        {
            const size_t k = keysStart + kExt;
            apfsW64(cat, k, (8ull << 60) | 100ull);
            apfsW64(cat, k + 8, 0);
        }

        // dir_rec value: inode id 100 (+ date zeros) — backward at valsStart-16
        {
            const size_t v = valsStart - vDirLen;
            apfsW64(cat, v, 100);
        }
        // inode value: parent@0, create@16, mod@24, mode@80, size@84
        {
            const size_t v = valsStart - (vDirLen + vInoLen);
            apfsW64(cat, v + 0, 2);         // parent root dir
            apfsW64(cat, v + 16, 1700000000ull * 1000000000ull);
            apfsW64(cat, v + 24, 1700000100ull * 1000000000ull);
            cat[v + 80] = 0x00; cat[v + 81] = 0x81; // mode 0x8100 (regular, LE u16)
            apfsW64(cat, v + 84, kBlk);     // size one block
        }
        // extent value: len_flags@0, phys@8, crypto_id@16
        c.cryptoId = 10 * (kBlk / 512); // position tweak of block 10
        {
            const size_t v = valsStart - (vDirLen + vInoLen + vExtLen);
            apfsW64(cat, v + 0, kBlk);  // len 4096, no flags
            apfsW64(cat, v + 8, 10);    // phys block 10
            apfsW64(cat, v + 16, c.cryptoId);
        }

        // payload: 4096 bytes deterministic, encrypted with crypto_id tweak
        c.plaintext.resize(kBlk);
        for (size_t i = 0; i < c.plaintext.size(); ++i)
            c.plaintext[i] = static_cast<uint8_t>((i / 256) ^ (i % 251));
        std::vector<uint8_t> encPayload = c.plaintext;
        uint64_t uno = c.cryptoId;
        for (size_t k = 0; k + 512 <= encPayload.size(); k += 512, ++uno)
            xtsCryptSector(c.vek, uno, encPayload.data() + k, true);
        put(10, encPayload);

        // encrypt the catalog node with the position tweak, then place it
        encryptApfsNodeInPlace(cat.data(), kBlk, 3, c.vek);
        put(3, cat);
    }

    // ---- keybags ----
    uint8_t kek[32];
    for (int i = 0; i < 32; ++i) kek[i] = static_cast<uint8_t>(i * 7 + 13);

    apfs::KekBlob kekBlob;
    for (int i = 0; i < 16; ++i) {
        kekBlob.salt[i] = static_cast<uint8_t>(0x40 + i);
        kekBlob.uuid[i] = static_cast<uint8_t>(0x90 + i);
    }
    kekBlob.iterations = 500;
    kekBlob.flags = 0;
    uint8_t dk[32];
    crypto::pbkdf2HmacSha256(reinterpret_cast<const uint8_t*>(c.password.data()),
                             c.password.size(), kekBlob.salt, 16, 500, dk, 32);
    kekBlob.wrappedKek.resize(64);
    size_t wl = 0;
    crypto::aesKwpWrap(dk, 32, kek, 32, kekBlob.wrappedKek.data(), 64, &wl);
    kekBlob.wrappedKek.resize(wl);

    apfs::VekBlob vekBlob;
    std::memcpy(vekBlob.uuid, c.volumeUuid, 16);
    vekBlob.flags = 0;
    vekBlob.wrappedVek.resize(64);
    crypto::aesKwpWrap(kek, 32, c.vek, 32, vekBlob.wrappedVek.data(), 64, &wl);
    vekBlob.wrappedVek.resize(wl);

    auto vekDer = apfs::encodeVekBlob(vekBlob);
    auto kekDer = apfs::encodeKekBlob(kekBlob);

    // container keybag: tag2 VEKBLOB + tag3 prange -> volume keybag at block 52
    {
        std::vector<uint8_t> prange(16, 0);
        for (int i = 0; i < 8; ++i) {
            prange[i] = static_cast<uint8_t>((52ull >> (8 * i)) & 0xFF);
            prange[8 + i] = static_cast<uint8_t>((2ull >> (8 * i)) & 0xFF);
        }
        auto kb = buildKeybag('s', {
            {apfs::kKbTagVolumeKey, {c.volumeUuid, vekDer}},
            {apfs::kKbTagVolumeUnlockRecords, {c.volumeUuid, prange}},
        });
        std::vector<uint8_t> kbArea(2 * kBlk, 0);
        std::memcpy(kbArea.data(), kb.data(), kb.size());
        apfs::encryptKeybagBlocks(kbArea.data(), kbArea.size(), 50, kBlk, c.containerUuid);
        std::memcpy(c.img.data() + 50 * kBlk, kbArea.data(), kbArea.size());
    }
    // volume keybag: tag3 KEKBLOB under the user uuid
    {
        uint8_t userUuid[16];
        for (int i = 0; i < 16; ++i) userUuid[i] = static_cast<uint8_t>(0x90 + i);
        auto kb = buildKeybag('r', {
            {apfs::kKbTagVolumeUnlockRecords, {userUuid, kekDer}},
        });
        std::vector<uint8_t> kbArea(2 * kBlk, 0);
        std::memcpy(kbArea.data(), kb.data(), kb.size());
        apfs::encryptKeybagBlocks(kbArea.data(), kbArea.size(), 52, kBlk, c.volumeUuid);
        std::memcpy(c.img.data() + 52 * kBlk, kbArea.data(), kbArea.size());
    }

    return c;
}

inline const FileRecord* findName(std::vector<FileRecord>& recs, const std::string& name) {
    for (auto& r : recs) {
        if (r.name == name) return &r;
    }
    return nullptr;
}

} // namespace apfsfv2
