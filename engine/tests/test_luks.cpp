#include "crypto/byteback_aes.h"
#include "crypto/byteback_sha256.h"
#include "crypto/byteback_argon2.h"
#include "fs/luks.h"
#include "fs/partition_scanner.h"
#include "io/volume_mapper_win.h"
#include "byteback_fs.h"
#include "byteback_io.h"
#include "scan_coordinator.h"
#include "fixtures/volume_fixtures.h"
#include <gtest/gtest.h>
#include <atomic>
#include <cstring>
#include <string>
#include <vector>

using namespace byteback;

namespace {

std::string toHex(const uint8_t* p, size_t n) {
    static const char* kHex = "0123456789abcdef";
    std::string s(n * 2, '0');
    for (size_t i = 0; i < n; ++i) {
        s[i * 2] = kHex[p[i] >> 4];
        s[i * 2 + 1] = kHex[p[i] & 0x0f];
    }
    return s;
}

} // namespace

TEST(Sha256, Fips180Abc) {
    uint8_t out[32];
    const char abc[] = "abc";
    crypto::sha256(reinterpret_cast<const uint8_t*>(abc), 3, out);
    EXPECT_EQ(toHex(out, 32), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
}

TEST(HmacSha256, Rfc4231Case1) {
    uint8_t key[20];
    std::memset(key, 0x0b, 20);
    const char* data = "Hi There";
    uint8_t out[32];
    crypto::hmacSha256(key, 20, reinterpret_cast<const uint8_t*>(data), 8, out);
    EXPECT_EQ(toHex(out, 32), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
}

TEST(Pbkdf2HmacSha256, PasswordSaltIter1Dk32) {
    const char* pass = "password";
    const char* salt = "salt";
    uint8_t out[32];
    crypto::pbkdf2HmacSha256(reinterpret_cast<const uint8_t*>(pass), 8,
                             reinterpret_cast<const uint8_t*>(salt), 4, 1, out, 32);
    EXPECT_EQ(toHex(out, 32), "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b");
}

TEST(Luks, ProbeFindsLuksMagic) {
    auto img = wrapLuks1(testfix::buildFat16Volume(), "secret");
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    EXPECT_EQ(probeVolumeAt(reader, 0, 512), VolumeFsKind::Luks);
    EXPECT_STREQ(volumeFsKindLabel(VolumeFsKind::Luks), "luks");
}

TEST(Luks, WrongPasswordDoesNotUnlock) {
    auto img = wrapLuks1(testfix::buildFat16Volume(), "secret");
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    auto unlocked = unlockLuks1WithPassword(reader, "wrong");
    EXPECT_FALSE(unlocked.success);
    EXPECT_FALSE(unlocked.error.empty());
}

TEST(Luks, UnlockPasswordListsFat16TestTxt) {
    auto img = wrapLuks1(testfix::buildFat16Volume(), "secret");
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    auto unlocked = unlockLuks1WithPassword(reader, "secret");
    ASSERT_TRUE(unlocked.success) << unlocked.error;
    ASSERT_TRUE(applyLuksMasterKey(reader, unlocked));

    bool found = false;
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scanAt(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running, unlocked.payloadOffsetBytes));
    EXPECT_TRUE(found) << "LUKS payload must expose FAT16 TEST.TXT";
}

TEST(Luks, UnlockPasswordOnMbrPartition) {
    auto luks = wrapLuks1(testfix::buildFat16Volume(), "secret");
    auto disk = testfix::buildMbrDiskWithFatPartition(luks, 2048);
    disk[450] = 0x83;
    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    auto unlocked = unlockLuks1WithPassword(reader, "secret");
    ASSERT_TRUE(unlocked.success) << unlocked.error;
    ASSERT_TRUE(applyLuksMasterKey(reader, unlocked));
    bool found = false;
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scanAt(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running, unlocked.payloadOffsetBytes));
    EXPECT_TRUE(found) << "LUKS in MBR partition must expose FAT16 TEST.TXT";
}

TEST(Luks, UnlockPasswordOnGptPartition) {
    auto luks = wrapLuks1(testfix::buildFat16Volume(), "secret");
    constexpr uint32_t ss = 512;
    constexpr uint32_t partStart = 2048;
    const uint32_t partSectors = static_cast<uint32_t>((luks.size() + ss - 1) / ss);
    const uint32_t diskSectors = partStart + partSectors;
    std::vector<uint8_t> disk(diskSectors * ss, 0);
    std::memcpy(disk.data() + partStart * ss, luks.data(), luks.size());
    uint8_t* h = disk.data() + ss;
    std::memcpy(h, "EFI PART", 8);
    uint64_t entryLba = 2;
    uint32_t num = 128;
    uint32_t esize = 128;
    std::memcpy(h + 72, &entryLba, 8);
    std::memcpy(h + 80, &num, 4);
    std::memcpy(h + 84, &esize, 4);
    uint8_t* e = disk.data() + 2 * ss;
    uint32_t guid1 = 0xEBD0A0A2;
    std::memcpy(e, &guid1, 4);
    e[4] = 1;
    uint64_t start = partStart, end = partStart + partSectors - 1;
    std::memcpy(e + 32, &start, 8);
    std::memcpy(e + 40, &end, 8);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    auto unlocked = unlockLuks1WithPassword(reader, "secret");
    ASSERT_TRUE(unlocked.success) << unlocked.error;
    ASSERT_TRUE(applyLuksMasterKey(reader, unlocked));
    bool found = false;
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scanAt(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running, unlocked.payloadOffsetBytes));
    EXPECT_TRUE(found) << "LUKS in GPT partition must expose FAT16 TEST.TXT";
}

TEST(Luks, UnlockPasswordOnApmPartition) {
    auto luks = wrapLuks1(testfix::buildFat16Volume(), "secret");
    auto disk = testfix::buildApmDiskWithFatPartition(luks, 64);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    auto unlocked = unlockLuks1WithPassword(reader, "secret");
    ASSERT_TRUE(unlocked.success) << unlocked.error;
    ASSERT_TRUE(applyLuksMasterKey(reader, unlocked));
    bool found = false;
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scanAt(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running, unlocked.payloadOffsetBytes));
    EXPECT_TRUE(found) << "LUKS in APM partition must expose FAT16 TEST.TXT";
}

TEST(ScanCoordinator, LuksDetectsHeader) {
    auto img = wrapLuks1(testfix::buildFat16Volume(), "secret");
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));

    std::vector<std::string> sources;
    std::atomic<bool> running{true};
    runQuickScan(reader, [&](const FileRecord& fr) {
        if (!fr.source.empty()) sources.push_back(fr.source);
    }, [&](uint64_t, uint64_t) {}, &running, nullptr);

    bool luks = false;
    for (const auto& s : sources) if (s == "luks_detect") luks = true;
    EXPECT_TRUE(luks);
}

TEST(ScanCoordinator, LuksUnlockQuickScanFindsTestTxt) {
    auto img = wrapLuks1(testfix::buildFat16Volume(), "secret");
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    auto unlocked = unlockLuks1WithPassword(reader, "secret");
    ASSERT_TRUE(unlocked.success) << unlocked.error;
    ASSERT_TRUE(applyLuksMasterKey(reader, unlocked));

    bool found = false;
    std::atomic<bool> running{true};
    runQuickScan(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, [&](uint64_t, uint64_t) {}, &running, nullptr);
    EXPECT_TRUE(found) << "unlocked LUKS quick scan must list FAT16 TEST.TXT";
}

TEST(Luks, UnlockPasswordAes256XtsListsFat16TestTxt) {
    auto img = wrapLuks1(testfix::buildFat16Volume(), "secret", 64);
    ASSERT_GE(img.size(), 112u);
    uint32_t kb = 0;
    std::memcpy(&kb, img.data() + 108, 4);
    kb = (kb >> 24) | ((kb >> 8) & 0xff00) | ((kb << 8) & 0xff0000) | (kb << 24);
    EXPECT_EQ(kb, 64u);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    auto unlocked = unlockLuks1WithPassword(reader, "secret");
    ASSERT_TRUE(unlocked.success) << unlocked.error;
    EXPECT_EQ(unlocked.masterKey.size(), 64u);
    ASSERT_TRUE(applyLuksMasterKey(reader, unlocked));
    bool found = false;
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scanAt(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running, unlocked.payloadOffsetBytes));
    EXPECT_TRUE(found) << "LUKS AES-256-XTS payload must expose FAT16 TEST.TXT";
}

TEST(Argon2, Rfc9106Vectors) {
    uint8_t password[32], salt[16], secret[8], ad[12];
    std::memset(password, 0x01, sizeof(password));
    std::memset(salt, 0x02, sizeof(salt));
    std::memset(secret, 0x03, sizeof(secret));
    std::memset(ad, 0x04, sizeof(ad));
    struct Vector {
        bool id;
        const char* hex;
    };
    const Vector vectors[] = {
        {false, "c814d9d1dc7f37aa13f0d77f2494bda1c8de6b016dd388d29952a4c4672b6ce8"},
        {true,  "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"},
    };
    for (const auto& v : vectors) {
        uint8_t out[32];
        ASSERT_TRUE(crypto::argon2KdfEx(password, sizeof(password), salt, sizeof(salt),
                                        secret, sizeof(secret), ad, sizeof(ad),
                                        3, 32, 4, out, sizeof(out), v.id));
        EXPECT_EQ(toHex(out, sizeof(out)), v.hex) << (v.id ? "argon2id" : "argon2i");
    }
}

TEST(Luks2, ProbeFindsVersionTwoMagic) {
    auto img = wrapLuks2(testfix::buildFat16Volume(), "secret");
    ASSERT_FALSE(img.empty());
    DiskReader reader;
    reader.attachMemoryVolume(img);
    EXPECT_TRUE(looksLikeLuks2(img.data(), img.size()));
    EXPECT_FALSE(looksLikeLuks1(img.data(), img.size()));
    EXPECT_EQ(probeVolumeAt(reader, 0, 512), VolumeFsKind::Luks);
}

TEST(Luks2, WrongPasswordDoesNotUnlock) {
    auto img = wrapLuks2(testfix::buildFat16Volume(), "secret");
    ASSERT_FALSE(img.empty());
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    auto unlocked = unlockLuks2WithPassword(reader, "wrong");
    EXPECT_FALSE(unlocked.success);
    EXPECT_FALSE(unlocked.error.empty());
}

TEST(Luks2, CorruptHeaderChecksumIsRejected) {
    auto img = wrapLuks2(testfix::buildFat16Volume(), "secret");
    ASSERT_FALSE(img.empty());
    img[4200] ^= 1; // inside the checksummed JSON area
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    auto unlocked = unlockLuks2WithPassword(reader, "secret");
    EXPECT_FALSE(unlocked.success);
    EXPECT_NE(unlocked.error.find("checksum"), std::string::npos);
}

TEST(Luks2, UnlockArgon2idPasswordListsFat16TestTxt) {
    auto img = wrapLuks2(testfix::buildFat16Volume(), "secret", true);
    ASSERT_FALSE(img.empty());
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    auto unlocked = unlockLuks2WithPassword(reader, "secret");
    ASSERT_TRUE(unlocked.success) << unlocked.error;
    EXPECT_EQ(unlocked.masterKey.size(), 64u);
    EXPECT_EQ(unlocked.sectorSize, 512u);
    ASSERT_TRUE(applyLuksMasterKey(reader, unlocked));

    bool found = false;
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scanAt(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running, unlocked.payloadOffsetBytes));
    EXPECT_TRUE(found) << "LUKS2 payload must expose FAT16 TEST.TXT";
}

TEST(Luks2, UnlockArgon2iPassword) {
    auto img = wrapLuks2(testfix::buildFat16Volume(), "secret", false);
    ASSERT_FALSE(img.empty());
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    auto unlocked = unlockLuks2WithPassword(reader, "secret");
    ASSERT_TRUE(unlocked.success) << unlocked.error;
    EXPECT_EQ(unlocked.masterKey.size(), 64u);
}

TEST(Luks2, UnlockPasswordOnMbrPartition) {
    auto luks = wrapLuks2(testfix::buildFat16Volume(), "secret");
    ASSERT_FALSE(luks.empty());
    auto disk = testfix::buildMbrDiskWithFatPartition(luks, 2048);
    disk[450] = 0x83;
    DiskReader reader;
    reader.attachMemoryVolume(std::move(disk));
    auto unlocked = unlockLuks2WithPassword(reader, "secret");
    ASSERT_TRUE(unlocked.success) << unlocked.error;
    ASSERT_TRUE(applyLuksMasterKey(reader, unlocked));
    bool found = false;
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scanAt(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running, unlocked.payloadOffsetBytes));
    EXPECT_TRUE(found) << "LUKS2 in MBR partition must expose FAT16 TEST.TXT";
}

TEST(Luks2, Unlock4096ByteSectorsWithPlain64Tweaks) {
    const auto plain = testfix::buildFat16Volume();
    auto img = wrapLuks2(plain, "secret", true, 4096);
    ASSERT_FALSE(img.empty());
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img));
    auto unlocked = unlockLuks2WithPassword(reader, "secret");
    ASSERT_TRUE(unlocked.success) << unlocked.error;
    EXPECT_EQ(unlocked.sectorSize, 4096u);
    ASSERT_TRUE(applyLuksMasterKey(reader, unlocked));

    uint8_t first[512] = {};
    ASSERT_TRUE(readComplete(reader.readBytes(unlocked.payloadOffsetBytes, sizeof(first), first), sizeof(first)));
    EXPECT_EQ(std::memcmp(first, plain.data(), sizeof(first)), 0)
        << "a 512-byte read inside a 4096-byte XTS unit must decrypt at the correct block offset";

    bool found = false;
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scanAt(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running, unlocked.payloadOffsetBytes));
    EXPECT_TRUE(found) << "4096-byte-sector LUKS2 payload must expose FAT16 TEST.TXT";
}

namespace byteback {
namespace luksdetail {
enum class LuksHash : uint8_t { Sha1 = 1, Sha256 = 2, Sha512 = 3 };
void sha1(const uint8_t* data, size_t len, uint8_t out[20]);
void sha512(const uint8_t* data, size_t len, uint8_t out[64]);
void hmacSha1(const uint8_t* key, size_t keyLen, const uint8_t* data, size_t dataLen, uint8_t out[20]);
void hmacSha512(const uint8_t* key, size_t keyLen, const uint8_t* data, size_t dataLen, uint8_t out[64]);
void pbkdf2HmacSha1(const uint8_t* pass, size_t passLen, const uint8_t* salt, size_t saltLen,
                    uint32_t iter, uint8_t* out, size_t outLen);
void pbkdf2HmacSha512(const uint8_t* pass, size_t passLen, const uint8_t* salt, size_t saltLen,
                      uint32_t iter, uint8_t* out, size_t outLen);
void afSplitZerosHash(LuksHash h, const uint8_t* src, uint8_t* dst, size_t block, unsigned stripes);
} // namespace luksdetail
} // namespace byteback

namespace {

std::string b64EncodeTest(const uint8_t* data, size_t len) {
    static const char* kAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (size_t i = 0; i < len; i += 3) {
        const uint32_t b0 = data[i];
        const uint32_t b1 = i + 1 < len ? data[i + 1] : 0;
        const uint32_t b2 = i + 2 < len ? data[i + 2] : 0;
        const uint32_t v = (b0 << 16) | (b1 << 8) | b2;
        out.push_back(kAlphabet[(v >> 18) & 63]);
        out.push_back(kAlphabet[(v >> 12) & 63]);
        out.push_back(i + 1 < len ? kAlphabet[(v >> 6) & 63] : '=');
        out.push_back(i + 2 < len ? kAlphabet[v & 63] : '=');
    }
    return out;
}

void wrBe16Test(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v);
}

void wrBe32Test(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8);
    p[3] = static_cast<uint8_t>(v);
}

void wrBe64Test(uint8_t* p, uint64_t v) {
    for (int i = 7; i >= 0; --i) {
        p[i] = static_cast<uint8_t>(v & 0xFFu);
        v >>= 8;
    }
}

std::vector<uint8_t> buildCustomLuks1(const std::vector<uint8_t>& payload,
                                      const std::string& password,
                                      const char* cipherMode,
                                      const char* hashName,
                                      luksdetail::LuksHash hashEnum,
                                      uint32_t keyBytes) {
    constexpr uint32_t kStripes = 4;
    constexpr uint32_t kIter = 4;
    constexpr uint32_t kKmSec = 8;
    constexpr uint32_t kPaySec = 32;
    const uint32_t payBytes = static_cast<uint32_t>(((payload.size() + 511) / 512) * 512);
    std::vector<uint8_t> img((static_cast<size_t>(kPaySec) * 512) + payBytes, 0);
    uint8_t* h = img.data();
    const uint8_t magic[6] = {'L', 'U', 'K', 'S', 0xBA, 0xBE};
    std::memcpy(h, magic, 6);
    wrBe16Test(h + 6, 1);
    std::memcpy(h + 8, "aes", 4);
    std::memcpy(h + 40, cipherMode, std::strlen(cipherMode) + 1);
    std::memcpy(h + 72, hashName, std::strlen(hashName) + 1);
    wrBe32Test(h + 104, kPaySec);
    wrBe32Test(h + 108, keyBytes);

    std::vector<uint8_t> mk(keyBytes);
    for (uint32_t i = 0; i < keyBytes; ++i) mk[i] = static_cast<uint8_t>(0x33u + i * 5u);
    uint8_t mkSalt[32], slotSalt[32];
    std::memset(mkSalt, 0x44, sizeof(mkSalt));
    std::memset(slotSalt, 0x55, sizeof(slotSalt));

    auto runPbkdf2 = [&](const uint8_t* p, size_t plen, const uint8_t* s, size_t slen,
                         uint32_t it, uint8_t* out, size_t olen) {
        if (hashEnum == luksdetail::LuksHash::Sha1)
            luksdetail::pbkdf2HmacSha1(p, plen, s, slen, it, out, olen);
        else if (hashEnum == luksdetail::LuksHash::Sha512)
            luksdetail::pbkdf2HmacSha512(p, plen, s, slen, it, out, olen);
        else
            crypto::pbkdf2HmacSha256(p, plen, s, slen, it, out, olen);
    };

    runPbkdf2(mk.data(), mk.size(), mkSalt, sizeof(mkSalt), kIter, h + 112, 20);
    std::memcpy(h + 132, mkSalt, sizeof(mkSalt));
    wrBe32Test(h + 164, kIter);
    std::memcpy(h + 168, "00000000-0000-0000-0000-000000000009", 36);
    uint8_t* slots = h + 208;
    for (uint32_t s = 0; s < 8; ++s) wrBe32Test(slots + s * 48, 0x0000DEADu);
    wrBe32Test(slots, 0x00AC71F3u);
    wrBe32Test(slots + 4, kIter);
    std::memcpy(slots + 8, slotSalt, sizeof(slotSalt));
    wrBe32Test(slots + 40, kKmSec);
    wrBe32Test(slots + 44, kStripes);

    std::vector<uint8_t> pwdKey(keyBytes);
    runPbkdf2(reinterpret_cast<const uint8_t*>(password.data()), password.size(),
              slotSalt, sizeof(slotSalt), kIter, pwdKey.data(), keyBytes);
    std::vector<uint8_t> af(static_cast<size_t>(keyBytes) * kStripes, 0);
    luksdetail::afSplitZerosHash(hashEnum, mk.data(), af.data(), keyBytes, kStripes);

    const bool isEssiv = (std::strcmp(cipherMode, "cbc-essiv:sha256") == 0);
    const size_t afSecs = (af.size() + 511) / 512;
    std::vector<uint8_t> afBuf(afSecs * 512, 0);
    std::memcpy(afBuf.data(), af.data(), af.size());
    for (size_t i = 0; i < afSecs; ++i) {
        if (isEssiv) {
            EXPECT_TRUE(crypto::luksCbcEssivSha256SectorCrypt(
                pwdKey.data(), keyBytes, i, afBuf.data() + i * 512, afBuf.data() + i * 512, 512, true));
        } else {
            uint8_t tweak[16]{};
            for (int b = 0; b < 8; ++b) tweak[b] = static_cast<uint8_t>(i >> (8 * b));
            if (keyBytes == 64)
                EXPECT_TRUE(crypto::xtsAes256Crypt(pwdKey.data(), tweak, afBuf.data() + i * 512,
                                                   afBuf.data() + i * 512, 512, true));
            else
                EXPECT_TRUE(crypto::xtsAes128Crypt(pwdKey.data(), tweak, afBuf.data() + i * 512,
                                                   afBuf.data() + i * 512, 512, true));
        }
    }
    std::memcpy(img.data() + kKmSec * 512, afBuf.data(), afBuf.size());

    for (size_t off = 0; off < payload.size(); off += 512) {
        uint8_t sec[512]{};
        const size_t n = std::min<size_t>(payload.size() - off, 512u);
        std::memcpy(sec, payload.data() + off, n);
        const uint64_t sectorNum = static_cast<uint64_t>(off / 512);
        if (isEssiv) {
            EXPECT_TRUE(crypto::luksCbcEssivSha256SectorCrypt(
                mk.data(), keyBytes, sectorNum, sec, sec, 512, true));
        } else {
            uint8_t tweak[16]{};
            for (int b = 0; b < 8; ++b) tweak[b] = static_cast<uint8_t>(sectorNum >> (8 * b));
            if (keyBytes == 64)
                EXPECT_TRUE(crypto::xtsAes256Crypt(mk.data(), tweak, sec, sec, 512, true));
            else
                EXPECT_TRUE(crypto::xtsAes128Crypt(mk.data(), tweak, sec, sec, 512, true));
        }
        std::memcpy(img.data() + kPaySec * 512 + off, sec, 512);
    }
    return img;
}

} // namespace

TEST(LuksHashes, Sha1AndSha512FipsAndRfcVectors) {
    const uint8_t abc[3] = {'a', 'b', 'c'};
    uint8_t dig1[20]{}, dig512[64]{};
    luksdetail::sha1(abc, 3, dig1);
    EXPECT_EQ(toHex(dig1, 20), "a9993e364706816aba3e25717850c26c9cd0d89d");
    luksdetail::sha512(abc, 3, dig512);
    EXPECT_EQ(toHex(dig512, 64),
              "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
              "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");

    uint8_t key[20];
    std::memset(key, 0x0b, sizeof(key));
    const uint8_t hi[8] = {'H','i',' ','T','h','e','r','e'};
    luksdetail::hmacSha1(key, sizeof(key), hi, sizeof(hi), dig1);
    EXPECT_EQ(toHex(dig1, 20), "b617318655057264e28bc0b6fb378c8ef146be00");
    luksdetail::hmacSha512(key, sizeof(key), hi, sizeof(hi), dig512);
    EXPECT_EQ(toHex(dig512, 64),
              "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
              "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854");

    const uint8_t pwd[8] = {'p','a','s','s','w','o','r','d'};
    const uint8_t salt[4] = {'s','a','l','t'};
    luksdetail::pbkdf2HmacSha1(pwd, 8, salt, 4, 2, dig1, 20);
    EXPECT_EQ(toHex(dig1, 20), "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957");
    luksdetail::pbkdf2HmacSha512(pwd, 8, salt, 4, 2, dig512, 64);
    EXPECT_EQ(toHex(dig512, 64),
              "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53c"
              "f76cab2868a39b9f7840edce4fef5a82be67335c77a6068e04112754f27ccf4e");
}

TEST(Luks, UnlockSha1AesCbcEssiv128And256ListsFat16TestTxt) {
    const auto fatVol = testfix::buildFat16Volume();
    for (uint32_t keyBytes : {uint32_t{16}, uint32_t{32}}) {
        auto img = buildCustomLuks1(fatVol, "legacy-pass", "cbc-essiv:sha256", "sha1",
                                    luksdetail::LuksHash::Sha1, keyBytes);
        DiskReader reader;
        reader.attachMemoryVolume(img, 512);

        // Wrong password must fail cleanly.
        EXPECT_FALSE(unlockLuks1WithPassword(reader, "bad-pass").success);

        auto unlocked = unlockLuks1WithPassword(reader, "legacy-pass");
        ASSERT_TRUE(unlocked.success) << unlocked.error << " (keyBytes=" << keyBytes << ")";
        EXPECT_EQ(unlocked.masterKey.size(), keyBytes);
        ASSERT_TRUE(applyLuksMasterKey(reader, unlocked));

        auto scanForTest = [&](DiskReader& r) {
            bool found = false;
            std::atomic<bool> running{true};
            FATParser fat;
            EXPECT_TRUE(fat.scanAt(r, [&](const FileRecord& fr) {
                if (fr.name.find("TEST") != std::string::npos) found = true;
            }, &running, unlocked.payloadOffsetBytes));
            return found;
        };
        EXPECT_TRUE(scanForTest(reader)) << "LUKS1 sha1/cbc-essiv:sha256 must list FAT16 TEST.TXT";

        auto cloned = reader.clone();
        ASSERT_NE(cloned, nullptr);
        EXPECT_TRUE(scanForTest(*cloned)) << "cloned DiskReader must preserve LUKS1 cbc-essiv:sha256 mode";
    }
}

TEST(Luks, UnlockSha512Aes256Xts) {
    const auto fatVol = testfix::buildFat16Volume();
    auto img = buildCustomLuks1(fatVol, "sha512-pass", "xts-plain64", "sha512",
                                luksdetail::LuksHash::Sha512, 64);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    auto unlocked = unlockLuks1WithPassword(reader, "sha512-pass");
    ASSERT_TRUE(unlocked.success) << unlocked.error;
    EXPECT_EQ(unlocked.masterKey.size(), 64u);
    ASSERT_TRUE(applyLuksMasterKey(reader, unlocked));

    bool found = false;
    std::atomic<bool> running{true};
    FATParser fat;
    ASSERT_TRUE(fat.scanAt(reader, [&](const FileRecord& fr) {
        if (fr.name.find("TEST") != std::string::npos) found = true;
    }, &running, unlocked.payloadOffsetBytes));
    EXPECT_TRUE(found);
}

TEST(Luks2, UnlockPbkdf2Sha512IvLargeSectorsAndSegmentSizeBound) {
    // Build a LUKS2 container with:
    //  - SHA-512 header checksum, PBKDF2-HMAC-SHA512 keyslot & digest, SHA-512 AFsplitter
    //  - segment sector_size=4096, flags=["iv-large-sectors"] (tweak = off/4096, NOT off/512!)
    //  - explicit numeric segment size = 8192 bytes, followed by 4096 bytes of unencrypted trailing data
    constexpr uint64_t kHdrSize = 0x4000;
    constexpr uint64_t kBinHdr = 4096;
    constexpr uint64_t kKeyslotStart = 2 * kHdrSize;
    constexpr uint32_t kKeyBytes = 64;
    constexpr uint32_t kStripes = 4000;
    constexpr uint64_t kAfLen = static_cast<uint64_t>(kKeyBytes) * kStripes;
    constexpr uint64_t kAreaSize = (kAfLen + 4095) / 4096 * 4096;
    constexpr uint64_t kPayloadOffset = kKeyslotStart + kAreaSize;
    constexpr uint64_t kSegmentSize = 8192;
    constexpr uint64_t kTrailingUnenc = 4096;

    std::vector<uint8_t> img(static_cast<size_t>(kPayloadOffset + kSegmentSize + kTrailingUnenc), 0);
    std::vector<uint8_t> masterKey(kKeyBytes);
    for (uint32_t i = 0; i < kKeyBytes; ++i) masterKey[i] = static_cast<uint8_t>(0x60u + i);

    uint8_t slotSalt[32], digestSalt[32];
    for (size_t i = 0; i < 32; ++i) {
        slotSalt[i] = static_cast<uint8_t>(0x10u + i);
        digestSalt[i] = static_cast<uint8_t>(0x80u + i);
    }

    const std::string pass = "luks2-sha512-4kn";
    std::vector<uint8_t> areaKey(kKeyBytes);
    luksdetail::pbkdf2HmacSha512(reinterpret_cast<const uint8_t*>(pass.data()), pass.size(),
                                 slotSalt, sizeof(slotSalt), 10, areaKey.data(), areaKey.size());
    std::vector<uint8_t> af(static_cast<size_t>(kAfLen), 0);
    luksdetail::afSplitZerosHash(luksdetail::LuksHash::Sha512, masterKey.data(), af.data(),
                                 kKeyBytes, kStripes);
    for (uint64_t i = 0; i < kAfLen / 512; ++i) {
        uint8_t tweak[16]{};
        for (int b = 0; b < 8; ++b) tweak[b] = static_cast<uint8_t>(i >> (8 * b));
        ASSERT_TRUE(crypto::xtsAes256Crypt(areaKey.data(), tweak, af.data() + i * 512,
                                           af.data() + i * 512, 512, true));
    }
    std::memcpy(img.data() + kKeyslotStart, af.data(), af.size());

    uint8_t digest[64]{};
    luksdetail::pbkdf2HmacSha512(masterKey.data(), masterKey.size(),
                                 digestSalt, sizeof(digestSalt), 10, digest, sizeof(digest));

    const uint64_t jsonSize = kHdrSize - kBinHdr;
    const uint64_t keyslotsSize = kPayloadOffset - 2 * kHdrSize;
    std::string json;
    json += "{\"keyslots\":{\"0\":{";
    json += "\"type\":\"luks2\",\"key_size\":64,";
    json += "\"af\":{\"type\":\"luks1\",\"stripes\":4000,\"hash\":\"sha512\"},";
    json += "\"area\":{\"type\":\"raw\",\"offset\":\"" + std::to_string(kKeyslotStart) +
            "\",\"size\":\"" + std::to_string(kAreaSize) +
            "\",\"encryption\":\"aes-xts-plain64\",\"key_size\":64},";
    json += "\"kdf\":{\"type\":\"pbkdf2\",\"hash\":\"sha512\",\"iterations\":10,\"salt\":\"" +
            b64EncodeTest(slotSalt, sizeof(slotSalt)) + "\"}";
    json += "}},\"tokens\":{},";
    json += "\"segments\":{\"0\":{\"type\":\"crypt\",\"offset\":\"" + std::to_string(kPayloadOffset) +
            "\",\"size\":\"" + std::to_string(kSegmentSize) +
            "\",\"iv_tweak\":\"0\",\"encryption\":\"aes-xts-plain64\",\"sector_size\":4096,"
            "\"flags\":[\"iv-large-sectors\"]}},";
    json += "\"digests\":{\"0\":{\"type\":\"pbkdf2\",\"keyslots\":[\"0\"],\"segments\":[\"0\"],"
            "\"hash\":\"sha512\",\"iterations\":10,\"salt\":\"" +
            b64EncodeTest(digestSalt, sizeof(digestSalt)) + "\",\"digest\":\"" +
            b64EncodeTest(digest, sizeof(digest)) + "\"}},";
    json += "\"config\":{\"json_size\":\"" + std::to_string(jsonSize) +
            "\",\"keyslots_size\":\"" + std::to_string(keyslotsSize) + "\"}}";
    ASSERT_LT(json.size() + 1, jsonSize);
    std::memcpy(img.data() + kBinHdr, json.data(), json.size());

    uint8_t* h = img.data();
    const uint8_t magic[6] = {'L', 'U', 'K', 'S', 0xBA, 0xBE};
    std::memcpy(h, magic, 6);
    wrBe16Test(h + 6, 2);
    wrBe64Test(h + 8, kHdrSize);
    wrBe64Test(h + 16, 1);
    std::memcpy(h + 72, "sha512", 7);
    std::memcpy(h + 168, "00000000-0000-0000-0000-000000000003", 36);
    uint8_t csum[64]{};
    luksdetail::sha512(img.data(), static_cast<size_t>(kHdrSize), csum);
    std::memcpy(h + 448, csum, sizeof(csum));

    // Encrypt two 4096-byte payload sectors using iv-large-sectors tweaks (0 and 1, NOT 0 and 8!).
    std::vector<uint8_t> plain(static_cast<size_t>(kSegmentSize));
    for (size_t i = 0; i < plain.size(); ++i) plain[i] = static_cast<uint8_t>((i * 11u + 7u) & 0xFFu);
    for (uint64_t off = 0; off < kSegmentSize; off += 4096) {
        uint8_t tweak[16]{};
        const uint64_t largeSectorNum = off / 4096;
        for (int b = 0; b < 8; ++b) tweak[b] = static_cast<uint8_t>(largeSectorNum >> (8 * b));
        ASSERT_TRUE(crypto::xtsAes256Crypt(masterKey.data(), tweak, plain.data() + off,
                                           img.data() + kPayloadOffset + off, 4096, true));
    }
    // Unencrypted trailing region past segment size bound.
    std::vector<uint8_t> trailing(static_cast<size_t>(kTrailingUnenc));
    for (size_t i = 0; i < trailing.size(); ++i) trailing[i] = static_cast<uint8_t>(0xD0u ^ (i & 0x3Fu));
    std::memcpy(img.data() + kPayloadOffset + kSegmentSize, trailing.data(), trailing.size());

    DiskReader reader;
    reader.attachMemoryVolume(img, 512);
    auto unlocked = unlockLuks2WithPassword(reader, pass);
    ASSERT_TRUE(unlocked.success) << unlocked.error;
    EXPECT_EQ(unlocked.sectorSize, 4096u);
    EXPECT_EQ(unlocked.payloadOffsetBytes, kPayloadOffset);
    ASSERT_TRUE(applyLuksMasterKey(reader, unlocked));
    EXPECT_EQ(reader.xtsDecryptEndBytes(), kPayloadOffset + kSegmentSize);

    auto verifyRead = [&](DiskReader& r) {
        std::vector<uint8_t> buf(static_cast<size_t>(kSegmentSize + kTrailingUnenc), 0);
        ASSERT_TRUE(r.readSectors(kPayloadOffset, static_cast<uint32_t>(buf.size()), buf.data()).success);
        EXPECT_EQ(std::memcmp(buf.data(), plain.data(), plain.size()), 0)
            << "iv-large-sectors payload (sector 0 tweak=0, sector 1 tweak=1) must decrypt cleanly";
        EXPECT_EQ(std::memcmp(buf.data() + kSegmentSize, trailing.data(), trailing.size()), 0)
            << "trailing unencrypted bytes past LUKS2 segment size must remain untouched";
    };
    verifyRead(reader);
    auto cloned = reader.clone();
    ASSERT_NE(cloned, nullptr);
    verifyRead(*cloned);
}

TEST(Luks2, Argon2MemoryAllocationFailureReportsDiagnosticError) {
    // Build a valid checksummed LUKS2 header whose Argon2id keyslot requests excessive RAM (8 GiB),
    // ensuring unlockLuks2WithPassword reports a clear memory error instead of claiming wrong passphrase.
    constexpr uint64_t kHdrSize = 0x4000;
    constexpr uint64_t kBinHdr = 4096;
    constexpr uint64_t kKeyslotStart = 2 * kHdrSize;
    constexpr uint64_t kAreaSize = 258048;
    constexpr uint64_t kPayloadOffset = kKeyslotStart + kAreaSize;

    std::vector<uint8_t> img(static_cast<size_t>(kPayloadOffset + 4096), 0);
    uint8_t salt[32]{};
    std::memset(salt, 0x22, sizeof(salt));
    uint8_t fakeDig[32]{};
    const uint64_t jsonSize = kHdrSize - kBinHdr;
    const uint64_t keyslotsSize = kPayloadOffset - 2 * kHdrSize;
    std::string json;
    json += "{\"keyslots\":{\"0\":{";
    json += "\"type\":\"luks2\",\"key_size\":64,";
    json += "\"af\":{\"type\":\"luks1\",\"stripes\":4000,\"hash\":\"sha256\"},";
    json += "\"area\":{\"type\":\"raw\",\"offset\":\"" + std::to_string(kKeyslotStart) +
            "\",\"size\":\"" + std::to_string(kAreaSize) +
            "\",\"encryption\":\"aes-xts-plain64\",\"key_size\":64},";
    json += "\"kdf\":{\"type\":\"argon2id\",\"time\":3,\"memory\":8388608,\"cpus\":4,\"salt\":\"" +
            b64EncodeTest(salt, sizeof(salt)) + "\"}";
    json += "}},\"tokens\":{},";
    json += "\"segments\":{\"0\":{\"type\":\"crypt\",\"offset\":\"" + std::to_string(kPayloadOffset) +
            "\",\"size\":\"dynamic\",\"iv_tweak\":\"0\",\"encryption\":\"aes-xts-plain64\",\"sector_size\":512}},";
    json += "\"digests\":{\"0\":{\"type\":\"pbkdf2\",\"keyslots\":[\"0\"],\"segments\":[\"0\"],"
            "\"hash\":\"sha256\",\"iterations\":1000,\"salt\":\"" +
            b64EncodeTest(salt, sizeof(salt)) + "\",\"digest\":\"" +
            b64EncodeTest(fakeDig, sizeof(fakeDig)) + "\"}},";
    json += "\"config\":{\"json_size\":\"" + std::to_string(jsonSize) +
            "\",\"keyslots_size\":\"" + std::to_string(keyslotsSize) + "\"}}";
    ASSERT_LT(json.size() + 1, jsonSize);
    std::memcpy(img.data() + kBinHdr, json.data(), json.size());

    uint8_t* h = img.data();
    const uint8_t magic[6] = {'L', 'U', 'K', 'S', 0xBA, 0xBE};
    std::memcpy(h, magic, 6);
    wrBe16Test(h + 6, 2);
    wrBe64Test(h + 8, kHdrSize);
    wrBe64Test(h + 16, 1);
    std::memcpy(h + 72, "sha256", 7);
    std::memcpy(h + 168, "00000000-0000-0000-0000-000000000004", 36);
    uint8_t csum[32]{};
    crypto::sha256(img.data(), static_cast<size_t>(kHdrSize), csum);
    std::memcpy(h + 448, csum, sizeof(csum));

    DiskReader reader;
    reader.attachMemoryVolume(std::move(img), 512);
    auto unlocked = unlockLuks2WithPassword(reader, "any-passphrase");
    EXPECT_FALSE(unlocked.success);
    EXPECT_NE(unlocked.error.find("ARGON2_MEMORY_ALLOCATION_ERROR"), std::string::npos) << unlocked.error;
    EXPECT_NE(unlocked.error.find("memory"), std::string::npos) << unlocked.error;
}
