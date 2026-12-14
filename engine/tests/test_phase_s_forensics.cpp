#include <gtest/gtest.h>

#include "byteback_api.h"
#include "forensic/hex_templates.h"
#include "forensic/sqlite_forensics.h"
#include "fs/android_source.h"
#include "fs/ios_backup.h"
#include "zlib.h"
#include "mbedtls/aes.h"
#include "mbedtls/md.h"
#include "mbedtls/pkcs5.h"
#include "../../third_party/sqlite3.h"

#include <cstdio>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

std::filesystem::path tempTestDir(const std::string& tag) {
    auto p = std::filesystem::temp_directory_path() / ("bb_phase_s_" + tag);
    std::error_code ec;
    std::filesystem::remove_all(p, ec);
    std::filesystem::create_directories(p, ec);
    return p;
}

std::vector<uint8_t> buildUstarTar(const std::string& name, const std::string& body) {
    std::vector<uint8_t> tar(1536u, 0);
    std::memcpy(tar.data(), name.data(), std::min<size_t>(name.size(), 99u));
    std::snprintf(reinterpret_cast<char*>(tar.data() + 100), 8, "%07o", 0644u);
    std::snprintf(reinterpret_cast<char*>(tar.data() + 108), 8, "%07o", 0u);
    std::snprintf(reinterpret_cast<char*>(tar.data() + 116), 8, "%07o", 0u);
    std::snprintf(reinterpret_cast<char*>(tar.data() + 124), 12, "%011llo",
                  static_cast<unsigned long long>(body.size()));
    std::snprintf(reinterpret_cast<char*>(tar.data() + 136), 12, "%011o", 0u);
    std::memset(tar.data() + 148, ' ', 8);
    tar[156] = '0';
    std::memcpy(tar.data() + 257, "ustar", 6);
    uint32_t sum = 0;
    for (size_t i = 0; i < 512u; ++i) sum += tar[i];
    std::snprintf(reinterpret_cast<char*>(tar.data() + 148), 8, "%06o", sum);
    std::memcpy(tar.data() + 512u, body.data(), std::min<size_t>(body.size(), 512u));
    return tar;
}

std::vector<uint8_t> deflateZlib(const std::vector<uint8_t>& src) {
    uLongf dstLen = compressBound(static_cast<uLong>(src.size()));
    std::vector<uint8_t> dst(dstLen);
    if (compress(dst.data(), &dstLen, src.data(), static_cast<uLong>(src.size())) != Z_OK) return {};
    dst.resize(dstLen);
    return dst;
}

std::string toHexStr(const uint8_t* p, size_t n) {
    static const char* d = "0123456789ABCDEF";
    std::string out;
    out.reserve(n * 2);
    for (size_t i = 0; i < n; ++i) {
        out.push_back(d[p[i] >> 4]);
        out.push_back(d[p[i] & 0xF]);
    }
    return out;
}

uint32_t testCrc32(const uint8_t* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
    }
    return ~crc;
}

} // namespace

TEST(PhaseSForensics, SqliteDeletedRowsAndIosSmsMobileArtifacts) {
    const auto dir = tempTestDir("sqlite_sms");
    const auto dbPath = dir / "sms.db";

    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open(dbPath.string().c_str(), &db), SQLITE_OK);
    const char* initSql =
        "PRAGMA secure_delete = OFF;"
        "PRAGMA journal_mode = DELETE;"
        "CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT);"
        "CREATE TABLE message (ROWID INTEGER PRIMARY KEY, handle_id INTEGER, text TEXT, date INTEGER, is_from_me INTEGER);"
        "INSERT INTO handle VALUES (1, '+905551234567');"
        "INSERT INTO message VALUES (1, 1, 'LiveSmsKeepMe', 1700000001, 0);"
        "INSERT INTO message VALUES (2, 1, 'DeletedSecretForensicMessage2026', 1700000002, 1);"
        "INSERT INTO message VALUES (3, 1, 'SecondLiveSms', 1700000003, 0);"
        "DELETE FROM message WHERE ROWID = 2;";
    char* errMsg = nullptr;
    ASSERT_EQ(sqlite3_exec(db, initSql, nullptr, nullptr, &errMsg), SQLITE_OK)
        << (errMsg ? errMsg : "");
    if (errMsg) sqlite3_free(errMsg);
    sqlite3_close(db);

    std::vector<char> jsonBuf(65536u, 0);
    ASSERT_EQ(bb_extract_mobile_artifacts(dbPath.string().c_str(), jsonBuf.data(), jsonBuf.size()), 0)
        << bb_last_error();
    const std::string json(jsonBuf.data());

    EXPECT_NE(json.find("\"kind\":\"ios_sms\""), std::string::npos);
    EXPECT_NE(json.find("LiveSmsKeepMe"), std::string::npos);
    EXPECT_NE(json.find("+905551234567"), std::string::npos);
    // Deleted row must be recovered from the SQLite freeblock/unallocated page space!
    EXPECT_NE(json.find("DeletedSecretForensicMessage2026"), std::string::npos);

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(PhaseSForensics, AndroidAbPlainAndAes256EncryptedRoundtrip) {
    const auto dir = tempTestDir("android_ab");
    const auto plainAb = dir / "plain.ab";
    const auto encAb = dir / "encrypted.ab";
    const auto outPlain = dir / "out_plain";
    const auto outEnc = dir / "out_enc";

    const std::string payloadText = "ANDROID_AB_RECOVERY_PAYLOAD_2026";
    const auto tar = buildUstarTar("apps/com.example/f/note.txt", payloadText);
    const auto ztar = deflateZlib(tar);
    ASSERT_FALSE(ztar.empty());

    // 1. Plain ("none") compressed .ab
    {
        std::ofstream f(plainAb, std::ios::binary);
        f << "ANDROID BACKUP\n5\n1\nnone\n";
        f.write(reinterpret_cast<const char*>(ztar.data()), static_cast<std::streamsize>(ztar.size()));
    }
    EXPECT_TRUE(byteback::isAndroidAbFile(plainAb.string()));
    std::string err;
    ASSERT_TRUE(byteback::extractAndroidAbToFolder(plainAb.string(), "", outPlain.string(), err)) << err;
    ASSERT_TRUE(std::filesystem::exists(outPlain / "apps" / "com.example" / "f" / "note.txt"));

    // 2. AES-256 encrypted .ab (real PBKDF2-HMAC-SHA1 + master key blob + CBC)
    const std::string password = "ab-secret-password";
    const uint8_t userSalt[8] = {1,2,3,4,5,6,7,8};
    const uint8_t ckSalt[8] = {8,7,6,5,4,3,2,1};
    const uint8_t userIv[16] = {0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x01};
    const uint8_t masterIv[16] = {0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2A,0x2B,0x2C,0x2D,0x2E,0x2F,0x30};
    const uint8_t masterKey[32] = {
        0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47,0x48,0x49,0x4A,0x4B,0x4C,0x4D,0x4E,0x4F,
        0x50,0x51,0x52,0x53,0x54,0x55,0x56,0x57,0x58,0x59,0x5A,0x5B,0x5C,0x5D,0x5E,0x5F
    };
    const uint32_t rounds = 1000u;

    uint8_t userKey[32]{};
    ASSERT_EQ(mbedtls_pkcs5_pbkdf2_hmac_ext(
        MBEDTLS_MD_SHA1, reinterpret_cast<const unsigned char*>(password.data()), password.size(),
        userSalt, sizeof(userSalt), rounds, 32u, userKey), 0);

    std::vector<uint8_t> mkPlain;
    mkPlain.push_back(16u);
    mkPlain.insert(mkPlain.end(), masterIv, masterIv + 16);
    mkPlain.push_back(32u);
    mkPlain.insert(mkPlain.end(), masterKey, masterKey + 32);
    mkPlain.push_back(4u);
    mkPlain.insert(mkPlain.end(), {0xDE, 0xAD, 0xBE, 0xEF});
    const uint8_t mkPad = static_cast<uint8_t>(16u - (mkPlain.size() % 16u));
    mkPlain.insert(mkPlain.end(), mkPad, mkPad);

    std::vector<uint8_t> mkEnc(mkPlain.size());
    uint8_t iv1[16];
    std::memcpy(iv1, userIv, 16);
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    mbedtls_aes_setkey_enc(&aes, userKey, 256);
    ASSERT_EQ(mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, mkPlain.size(), iv1, mkPlain.data(), mkEnc.data()), 0);
    mbedtls_aes_free(&aes);

    std::vector<uint8_t> payPlain = ztar;
    const uint8_t pPad = static_cast<uint8_t>(16u - (payPlain.size() % 16u));
    payPlain.insert(payPlain.end(), pPad, pPad);
    std::vector<uint8_t> payEnc(payPlain.size());
    uint8_t iv2[16];
    std::memcpy(iv2, masterIv, 16);
    mbedtls_aes_init(&aes);
    mbedtls_aes_setkey_enc(&aes, masterKey, 256);
    ASSERT_EQ(mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, payPlain.size(), iv2, payPlain.data(), payEnc.data()), 0);
    mbedtls_aes_free(&aes);

    {
        std::ofstream f(encAb, std::ios::binary);
        f << "ANDROID BACKUP\n5\n1\nAES-256\n"
          << toHexStr(userSalt, sizeof(userSalt)) << "\n"
          << toHexStr(ckSalt, sizeof(ckSalt)) << "\n"
          << rounds << "\n"
          << toHexStr(userIv, sizeof(userIv)) << "\n"
          << toHexStr(mkEnc.data(), mkEnc.size()) << "\n";
        f.write(reinterpret_cast<const char*>(payEnc.data()), static_cast<std::streamsize>(payEnc.size()));
    }

    ASSERT_TRUE(byteback::extractAndroidAbToFolder(encAb.string(), password, outEnc.string(), err)) << err;
    std::ifstream extracted(outEnc / "apps" / "com.example" / "f" / "note.txt", std::ios::binary);
    std::string got((std::istreambuf_iterator<char>(extracted)), std::istreambuf_iterator<char>());
    EXPECT_EQ(got, payloadText);

    // Wrong password must fail cleanly
    EXPECT_FALSE(byteback::extractAndroidAbToFolder(encAb.string(), "wrong-pass", (dir / "bad").string(), err));

    // iOS USB & Root ADB probes return gracefully even when no phone is connected
    (void)byteback::listConnectedIosUsbDevices();
    EXPECT_TRUE(byteback::probeRootAdbBlockDevices("").empty());

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(PhaseSForensics, DuplicateFinderAndFolderSpaceAnalyzer) {
    const auto dir = tempTestDir("dup_space");
    std::filesystem::create_directories(dir / "photos");
    std::filesystem::create_directories(dir / "docs");

    const std::string dupPayload(12000u, 'X');
    const std::string uniquePayload(12000u, 'Y'); // same size, different hash!
    { std::ofstream f(dir / "photos" / "a.jpg", std::ios::binary); f << dupPayload; }
    { std::ofstream f(dir / "docs" / "a_copy.jpg", std::ios::binary); f << dupPayload; }
    { std::ofstream f(dir / "docs" / "unique.txt", std::ios::binary); f << uniquePayload; }

    std::vector<char> dupJson(65536u, 0);
    ASSERT_EQ(bb_find_duplicates(dir.string().c_str(), dupJson.data(), dupJson.size()), 0) << bb_last_error();
    const std::string ds(dupJson.data());
    EXPECT_NE(ds.find("\"totalGroups\":1"), std::string::npos);
    EXPECT_NE(ds.find("\"totalDuplicateFiles\":1"), std::string::npos);
    EXPECT_NE(ds.find("\"totalWastedBytes\":12000"), std::string::npos);
    EXPECT_EQ(ds.find("unique.txt"), std::string::npos);

    std::vector<char> spaceJson(65536u, 0);
    ASSERT_EQ(bb_analyze_folder_space(dir.string().c_str(), spaceJson.data(), spaceJson.size()), 0) << bb_last_error();
    const std::string ss(spaceJson.data());
    EXPECT_NE(ss.find("\"totalBytes\":36000"), std::string::npos);
    EXPECT_NE(ss.find("\"fileCount\":3"), std::string::npos);
    EXPECT_NE(ss.find("\".jpg\""), std::string::npos);
    EXPECT_NE(ss.find("\"docs\""), std::string::npos);

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(PhaseSForensics, InteractiveHexTemplatePatcherUpdatesGptCrcAndUndoRestores) {
    const auto dir = tempTestDir("hex_tpl_patch");
    const auto imgPath = dir / "gpt_disk.img";
    const auto undoPath = dir / "gpt.hxundo";

    // Build a minimal raw disk image with a valid GPT Header at LBA 1 (offset 512).
    std::vector<uint8_t> disk(16u * 512u, 0);
    uint8_t* gpt = disk.data() + 512u;
    std::memcpy(gpt, "EFI PART", 8);
    gpt[8] = 0x00; gpt[9] = 0x00; gpt[10] = 0x01; gpt[11] = 0x00; // rev 1.0
    gpt[12] = 92u; // header size = 92
    gpt[24] = 1u;  // Current LBA = 1
    gpt[32] = 15u; // Backup LBA = 15
    gpt[40] = 34u; // First usable LBA = 34
    gpt[48] = 100u; // Last usable LBA = 100
    gpt[72] = 2u;  // Partition entries LBA = 2
    gpt[80] = 128u; // Partition entry count = 128
    gpt[84] = 128u; // Partition entry size = 128
    const uint32_t origCrc = testCrc32(gpt, 92u);
    gpt[16] = static_cast<uint8_t>(origCrc & 0xFFu);
    gpt[17] = static_cast<uint8_t>((origCrc >> 8) & 0xFFu);
    gpt[18] = static_cast<uint8_t>((origCrc >> 16) & 0xFFu);
    gpt[19] = static_cast<uint8_t>((origCrc >> 24) & 0xFFu);

    {
        std::ofstream f(imgPath, std::ios::binary);
        f.write(reinterpret_cast<const char*>(disk.data()), static_cast<std::streamsize>(disk.size()));
    }

    // Patch "Last usable LBA" from 100 -> 200 via bb_patch_hex_template_field
    ASSERT_EQ(bb_patch_hex_template_field(
        imgPath.string().c_str(), 512u, "gpt", "Last usable LBA", "200", undoPath.string().c_str()), 0)
        << bb_last_error();

    // Verify new value AND automatically recalculated valid GPT Header CRC-32!
    std::vector<uint8_t> after(512u, 0);
    {
        std::ifstream f(imgPath, std::ios::binary);
        f.seekg(512);
        f.read(reinterpret_cast<char*>(after.data()), 512);
    }
    EXPECT_EQ(after[48], 200u);
    const uint32_t storedCrc = static_cast<uint32_t>(after[16]) |
                               (static_cast<uint32_t>(after[17]) << 8) |
                               (static_cast<uint32_t>(after[18]) << 16) |
                               (static_cast<uint32_t>(after[19]) << 24);
    EXPECT_NE(storedCrc, origCrc);
    std::vector<uint8_t> crcCheck(after.begin(), after.begin() + 92);
    crcCheck[16] = crcCheck[17] = crcCheck[18] = crcCheck[19] = 0;
    EXPECT_EQ(storedCrc, testCrc32(crcCheck.data(), 92u));

    // Undo restores exact original bytes including original CRC-32!
    ASSERT_EQ(bb_restore_sector_patch_undo(imgPath.string().c_str(), undoPath.string().c_str()), 0)
        << bb_last_error();
    std::vector<uint8_t> restored(512u, 0);
    {
        std::ifstream f(imgPath, std::ios::binary);
        f.seekg(512);
        f.read(reinterpret_cast<char*>(restored.data()), 512);
    }
    EXPECT_EQ(std::memcmp(restored.data(), disk.data() + 512u, 512u), 0);

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}
