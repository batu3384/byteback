#include "fs/apfs_crypto.h"

#include "crypto/byteback_aes.h"
#include "crypto/byteback_aes_kwp.h"
#include "crypto/byteback_sha256.h"

#include <cstring>

namespace byteback {
namespace apfs {

namespace {

void scrubMem(void* p, size_t n) {
    if (!p || n == 0) return;
    volatile uint8_t* vp = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) vp[i] = 0;
}

struct ScopedScrub {
    void* ptr;
    size_t len;
    ScopedScrub(void* p, size_t n) : ptr(p), len(n) {}
    ~ScopedScrub() { scrubMem(ptr, len); }
    ScopedScrub(const ScopedScrub&) = delete;
    ScopedScrub& operator=(const ScopedScrub&) = delete;
};

uint16_t le16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}
uint32_t le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

void xtsTweakFromSector(uint64_t sector, uint8_t tweak[16]) {
    std::memset(tweak, 0, 16);
    for (int i = 0; i < 8; ++i) tweak[i] = static_cast<uint8_t>(sector >> (8 * i));
}

void cryptKeybagBlocks(uint8_t* data, size_t size, uint64_t startBlock,
                       uint32_t blockSize, const uint8_t uuid[16], bool encrypt) {
    if (blockSize == 0) blockSize = 4096;
    uint8_t key32[32]{};
    ScopedScrub scrubKey(key32, sizeof(key32));
    std::memcpy(key32, uuid, 16);
    std::memcpy(key32 + 16, uuid, 16);
    // Tweak = 512-byte unit number relative to container start, even on 4k media.
    uint64_t uno = startBlock * (blockSize / 512);
    uint8_t tweak[16]{};
    ScopedScrub scrubTweak(tweak, sizeof(tweak));
    for (size_t k = 0; k + 512 <= size; k += 512, ++uno) {
        xtsTweakFromSector(uno, tweak);
        crypto::xtsAes128Crypt(key32, tweak, data + k, data + k, 512, encrypt);
    }
}

// ---- minimal DER reader for the keybag packed objects ----------------------
// Tags are context-specific: primitive [n] = 0x80+n, constructed [n] = 0xa0+n.
// Lengths are definite short/long form per X.690.

struct Tlv {
    uint8_t tag = 0;
    const uint8_t* val = nullptr;
    size_t len = 0;
    const uint8_t* next = nullptr; // first byte after this TLV
    const uint8_t* end = nullptr;  // end of val
};

bool readTlv(const uint8_t* p, const uint8_t* end, Tlv& out) {
    if (p + 2 > end) return false;
    out.tag = p[0];
    size_t len = p[1];
    size_t hdr = 2;
    if (len & 0x80) {
        const size_t n = len & 0x7F;
        if (n == 0 || n > 4 || p + 2 + n > end) return false;
        len = 0;
        for (size_t i = 0; i < n; ++i) len = (len << 8) | p[2 + i];
        hdr = 2 + n;
    }
    if (p + hdr + len > end) return false;
    out.val = p + hdr;
    out.len = len;
    out.end = out.val + len;
    out.next = out.end;
    return true;
}

bool readUint(const Tlv& tlv, uint64_t& out) {
    if (tlv.len == 0 || tlv.len > 8) return false;
    out = 0;
    for (size_t i = 0; i < tlv.len; ++i) out = (out << 8) | tlv.val[i];
    return true;
}

// Decode the shared blob header: SEQUENCE { [0] int, [1] hmac, [2] salt, [3] SEQ { ... } }
// Sets innerEnd/innerPos at the constructed [3] contents and copies uuid+flags.
bool decodeBlobHeader(const uint8_t* der, size_t len, const uint8_t*& innerPos, const uint8_t*& innerEnd,
                      uint8_t uuidOut[16], uint64_t& flagsOut) {
    Tlv seq;
    if (!readTlv(der, der + len, seq) || seq.tag != 0x30) return false;
    const uint8_t* p = seq.val;
    const uint8_t* end = seq.end;

    Tlv t;
    if (!readTlv(p, end, t) || t.tag != 0x80) return false; // unknown int
    p = t.next;
    if (!readTlv(p, end, t) || t.tag != 0x81) return false; // hmac octet string
    p = t.next;
    if (!readTlv(p, end, t) || t.tag != 0x82) return false; // hmac salt
    p = t.next;
    if (!readTlv(p, end, t) || t.tag != 0xA3) return false; // keyblob constructed
    const uint8_t* ip = t.val;
    innerEnd = t.end;

    Tlv it;
    if (!readTlv(ip, innerEnd, it) || it.tag != 0x80) return false; // unknown int
    ip = it.next;
    if (!readTlv(ip, innerEnd, it) || it.tag != 0x81 || it.len != 16) return false; // uuid
    std::memcpy(uuidOut, it.val, 16);
    ip = it.next;
    if (!readTlv(ip, innerEnd, it) || it.tag != 0x82) return false; // flags/metadata
    // apfs-fuse stores flags inside a small raw metadata blob, little-endian
    // after a byte swap; observed blobs carry the flags in the first bytes.
    flagsOut = 0;
    const size_t take = it.len < 8 ? it.len : 8;
    for (size_t i = 0; i < take; ++i) flagsOut |= static_cast<uint64_t>(it.val[i]) << (8 * i);
    innerPos = it.next;
    return true;
}

} // namespace

bool parseKeybag(const uint8_t* data, size_t size, std::vector<KeybagEntry>& out) {
    out.clear();
    if (size < 32 + 16) return false;
    // obj_phys.o_type @24 must be 0x6b657973 ("syek") or 0x72656373 ("scer")
    const uint32_t otype = le32(data + 24);
    if (otype != 0x6B657973u && otype != 0x72656373u) return false;
    const uint8_t* locker = data + 32;
    if (le16(locker) != 2) return false; // kl_version
    const uint16_t nkeys = le16(locker + 2);
    const uint32_t nbytes = le32(locker + 4);
    if (nkeys == 0 || nkeys > 256) return false;
    if (32ull + nbytes > size) return false;

    size_t off = 32 + 16;
    const size_t bagEnd = 32ull + nbytes;
    for (uint16_t i = 0; i < nkeys; ++i) {
        if (off + 24 > bagEnd) return false;
        KeybagEntry e;
        std::memcpy(e.uuid, data + off, 16);
        e.tag = le16(data + off + 16);
        const uint16_t klen = le16(data + off + 18);
        off += 24;
        if (off + klen > bagEnd) return false;
        e.data.assign(data + off, data + off + klen);
        off += klen;
        if (off % 16) off += 16 - (off % 16); // entries are 16-byte aligned
        out.push_back(std::move(e));
    }
    return true;
}

void decryptKeybagBlocks(uint8_t* data, size_t size, uint64_t startBlock,
                         uint32_t blockSize, const uint8_t uuid[16]) {
    cryptKeybagBlocks(data, size, startBlock, blockSize, uuid, false);
}
void encryptKeybagBlocks(uint8_t* data, size_t size, uint64_t startBlock,
                         uint32_t blockSize, const uint8_t uuid[16]) {
    cryptKeybagBlocks(data, size, startBlock, blockSize, uuid, true);
}

bool decodeKekBlob(const uint8_t* der, size_t len, KekBlob& out) {
    const uint8_t* ip = nullptr;
    const uint8_t* iend = nullptr;
    if (!decodeBlobHeader(der, len, ip, iend, out.uuid, out.flags)) return false;
    Tlv t;
    if (!readTlv(ip, iend, t) || t.tag != 0x83) return false; // wrapped kek
    out.wrappedKek.assign(t.val, t.val + t.len);
    ip = t.next;
    if (!readTlv(ip, iend, t) || t.tag != 0x84) return false; // iterations
    if (!readUint(t, out.iterations)) return false;
    ip = t.next;
    if (!readTlv(ip, iend, t) || t.tag != 0x85 || t.len != 16) return false; // salt
    std::memcpy(out.salt, t.val, 16);
    return true;
}

bool decodeVekBlob(const uint8_t* der, size_t len, VekBlob& out) {
    const uint8_t* ip = nullptr;
    const uint8_t* iend = nullptr;
    if (!decodeBlobHeader(der, len, ip, iend, out.uuid, out.flags)) return false;
    Tlv t;
    if (!readTlv(ip, iend, t) || t.tag != 0x83) return false; // wrapped vek
    out.wrappedVek.assign(t.val, t.val + t.len);
    return true;
}

bool unwrapKekWithPassword(const std::string& password, const KekBlob& blob,
                           uint8_t kekOut[32], size_t& kekLenOut) {
    if (blob.iterations == 0 || blob.iterations > 100000000) return false;
    uint8_t dk[32]{};
    ScopedScrub scrubDk(dk, sizeof(dk));
    crypto::pbkdf2HmacSha256(reinterpret_cast<const uint8_t*>(password.data()), password.size(),
                             blob.salt, sizeof(blob.salt), static_cast<uint32_t>(blob.iterations),
                             dk, sizeof(dk));
    // flags bit 1 (0x2): CoreStorage AES-128 wrap; otherwise AES-256.
    const bool cs = (blob.flags & 0x2) != 0;
    const size_t keyBytes = cs ? 16 : 32;
    size_t outLen = 0;
    if (!crypto::aesKwpUnwrap(dk, keyBytes, blob.wrappedKek.data(), blob.wrappedKek.size(),
                              kekOut, 32, &outLen)) {
        // Password change after CoreStorage migration can leave a 256-bit wrap
        // under a 128-bit-keyed KEK — retry with the other width before failing.
        if (!crypto::aesKwpUnwrap(dk, keyBytes == 16 ? 32 : 16, blob.wrappedKek.data(),
                                  blob.wrappedKek.size(), kekOut, 32, &outLen)) {
            scrubMem(kekOut, 32);
            kekLenOut = 0;
            return false;
        }
    }
    // A migrated KEK can be zero-padded to 32 bytes; trim the zero tail.
    if (outLen == 32) {
        bool tailZero = true;
        for (size_t i = 16; i < 32; ++i) {
            if (kekOut[i] != 0) { tailZero = false; break; }
        }
        if (tailZero) outLen = 16;
    }
    if (outLen != 16 && outLen != 32) {
        scrubMem(kekOut, 32);
        kekLenOut = 0;
        return false;
    }
    kekLenOut = outLen;
    return true;
}

bool unwrapVek(const VekBlob& blob, const uint8_t* kek, size_t kekLen, uint8_t vekOut[32]) {
    scrubMem(vekOut, 32);
    const bool cs = (blob.flags & 0x2) != 0;
    size_t outLen = 0;
    if (cs) {
        // CoreStorage 128-bit VEK: wrap key is the first 16 bytes of the KEK.
        const size_t useLen = kekLen >= 16 ? 16 : kekLen;
        if (!crypto::aesKwpUnwrap(kek, useLen, blob.wrappedVek.data(), blob.wrappedVek.size(),
                                  vekOut, 32, &outLen) || outLen != 16) {
            scrubMem(vekOut, 32);
            return false;
        }
        // Extend to the 256-bit XTS key: SHA256(vek || uuid), first 16 bytes.
        uint8_t buf[32]{};
        ScopedScrub scrubBuf(buf, sizeof(buf));
        std::memcpy(buf, vekOut, 16);
        std::memcpy(buf + 16, blob.uuid, 16);
        uint8_t hash[32]{};
        ScopedScrub scrubHash(hash, sizeof(hash));
        crypto::sha256(buf, sizeof(buf), hash);
        std::memcpy(vekOut + 16, hash, 16);
        return true;
    }
    if (!crypto::aesKwpUnwrap(kek, kekLen, blob.wrappedVek.data(), blob.wrappedVek.size(),
                              vekOut, 32, &outLen) ||
        (outLen != 16 && outLen != 32)) {
        scrubMem(vekOut, 32);
        return false;
    }
    return true;
}

namespace {

void appendTlv(std::vector<uint8_t>& out, uint8_t tag, const uint8_t* val, size_t len) {
    out.push_back(tag);
    if (len < 0x80) {
        out.push_back(static_cast<uint8_t>(len));
    } else {
        out.push_back(static_cast<uint8_t>(0x80 | 1));
        out.push_back(static_cast<uint8_t>(len));
    }
    out.insert(out.end(), val, val + len);
}

void appendUintTlv(std::vector<uint8_t>& out, uint8_t tag, uint64_t v) {
    uint8_t buf[8];
    int n = 0;
    uint64_t x = v;
    do {
        buf[7 - n] = static_cast<uint8_t>(x & 0xFF);
        x >>= 8;
        ++n;
    } while (x != 0);
    if (buf[8 - n] & 0x80) {
        // keep positive — prepend zero inside the value
        std::vector<uint8_t> tmp(1, 0);
        tmp.insert(tmp.end(), buf + 8 - n, buf + 8);
        appendTlv(out, tag, tmp.data(), tmp.size());
        return;
    }
    appendTlv(out, tag, buf + 8 - n, n);
}

std::vector<uint8_t> encodeBlobCommon(const uint8_t uuid[16], uint64_t flags) {
    // inner constructed [3]
    std::vector<uint8_t> inner;
    appendUintTlv(inner, 0x80, 0); // unknown int
    appendTlv(inner, 0x81, uuid, 16);
    uint8_t fb[8] = {};
    for (int i = 0; i < 8; ++i) fb[i] = static_cast<uint8_t>(flags >> (8 * i));
    appendTlv(inner, 0x82, fb, sizeof(fb));
    return inner;
}

std::vector<uint8_t> sealBlob(const std::vector<uint8_t>& inner) {
    std::vector<uint8_t> body;
    appendUintTlv(body, 0x80, 0); // outer unknown int
    uint8_t zeros32[32] = {};
    appendTlv(body, 0x81, zeros32, sizeof(zeros32)); // hmac (fixture-grade: zeroed)
    uint8_t salt8[8] = {};
    appendTlv(body, 0x82, salt8, sizeof(salt8)); // hmac salt
    std::vector<uint8_t> seqInner;
    appendTlv(seqInner, 0xA3, inner.data(), inner.size());
    body.insert(body.end(), seqInner.begin(), seqInner.end());
    std::vector<uint8_t> out;
    appendTlv(out, 0x30, body.data(), body.size());
    return out;
}

} // namespace

std::vector<uint8_t> encodeKekBlob(const KekBlob& blob) {
    std::vector<uint8_t> inner = encodeBlobCommon(blob.uuid, blob.flags);
    appendTlv(inner, 0x83, blob.wrappedKek.data(), blob.wrappedKek.size());
    appendUintTlv(inner, 0x84, blob.iterations);
    appendTlv(inner, 0x85, blob.salt, 16);
    return sealBlob(inner);
}

std::vector<uint8_t> encodeVekBlob(const VekBlob& blob) {
    std::vector<uint8_t> inner = encodeBlobCommon(blob.uuid, blob.flags);
    appendTlv(inner, 0x83, blob.wrappedVek.data(), blob.wrappedVek.size());
    return sealBlob(inner);
}

} // namespace apfs
} // namespace byteback
