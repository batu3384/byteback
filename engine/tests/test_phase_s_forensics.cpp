#include <gtest/gtest.h>

#include "byteback_api.h"
#include "forensic/audit_logger.h"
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

TEST(PhaseSForensics, JsonReportApisReturnMinusTwoWhenBufferTooSmall) {
    const auto dir = tempTestDir("json_trunc");
    const auto dbPath = dir / "sms.db";
    std::filesystem::create_directories(dir / "sub");

    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open(dbPath.string().c_str(), &db), SQLITE_OK);
    const char* sql =
        "CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT);"
        "CREATE TABLE message (ROWID INTEGER PRIMARY KEY, handle_id INTEGER, text TEXT, date INTEGER, is_from_me INTEGER);"
        "INSERT INTO handle VALUES (1, '+905559998877');"
        "INSERT INTO message VALUES (1, 1, 'HelloBufferOverflowCheck2026', 1700000100, 1);";
    char* errMsg = nullptr;
    ASSERT_EQ(sqlite3_exec(db, sql, nullptr, nullptr, &errMsg), SQLITE_OK) << (errMsg ? errMsg : "");
    if (errMsg) sqlite3_free(errMsg);
    sqlite3_close(db);

    const std::string payload(4096u, 'Z');
    { std::ofstream f(dir / "sub" / "one.bin", std::ios::binary); f << payload; }
    { std::ofstream f(dir / "sub" / "two.bin", std::ios::binary); f << payload; }

    char tiny[24]{};
    // 0-byte capacity is an invalid argument (-1); too-small non-zero buffer returns -2.
    EXPECT_EQ(bb_extract_mobile_artifacts(dbPath.string().c_str(), tiny, 0), -1);
    EXPECT_EQ(bb_extract_mobile_artifacts(dbPath.string().c_str(), tiny, sizeof(tiny)), -2);
    EXPECT_EQ(tiny[0], '\0');
    EXPECT_GT(std::strlen(bb_last_error()), 0u);

    EXPECT_EQ(bb_find_duplicates(dir.string().c_str(), tiny, 0), -1);
    EXPECT_EQ(bb_find_duplicates(dir.string().c_str(), tiny, sizeof(tiny)), -2);
    EXPECT_EQ(tiny[0], '\0');
    EXPECT_GT(std::strlen(bb_last_error()), 0u);

    EXPECT_EQ(bb_analyze_folder_space(dir.string().c_str(), tiny, 0), -1);
    EXPECT_EQ(bb_analyze_folder_space(dir.string().c_str(), tiny, sizeof(tiny)), -2);
    EXPECT_EQ(tiny[0], '\0');
    EXPECT_GT(std::strlen(bb_last_error()), 0u);

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(PhaseSForensics, SectorPatchRejectsSelfAliasExistingUndoAndWritesAuditLog) {
    const auto dir = tempTestDir("patch_guards");
    const auto imgPath = dir / "evidence.raw";
    const auto undo1 = dir / "patch1.hxundo";

    std::vector<uint8_t> orig(8192u, 0x3Cu);
    // Valid GPT header at LBA 1 (512) so template patcher can also be exercised.
    uint8_t* gpt = orig.data() + 512u;
    std::memset(gpt, 0, 512u);
    std::memcpy(gpt, "EFI PART", 8);
    gpt[8] = 0x00; gpt[9] = 0x00; gpt[10] = 0x01; gpt[11] = 0x00;
    gpt[12] = 92u;
    gpt[24] = 1u;
    gpt[32] = 15u;
    gpt[40] = 34u;
    gpt[48] = 100u;
    gpt[72] = 2u;
    gpt[80] = 128u;
    gpt[84] = 128u;
    const uint32_t origCrc = testCrc32(gpt, 92u);
    gpt[16] = static_cast<uint8_t>(origCrc & 0xFFu);
    gpt[17] = static_cast<uint8_t>((origCrc >> 8) & 0xFFu);
    gpt[18] = static_cast<uint8_t>((origCrc >> 16) & 0xFFu);
    gpt[19] = static_cast<uint8_t>((origCrc >> 24) & 0xFFu);

    {
        std::ofstream f(imgPath, std::ios::binary);
        f.write(reinterpret_cast<const char*>(orig.data()), static_cast<std::streamsize>(orig.size()));
    }

    auto readAll = [](const std::filesystem::path& p) {
        std::ifstream f(p, std::ios::binary);
        return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)),
                                    std::istreambuf_iterator<char>());
    };

    const uint8_t patchA[4] = {0xDE, 0xAD, 0xBE, 0xEF};
    const uint8_t patchB[4] = {0x11, 0x22, 0x33, 0x44};

    // 1. undo_backup_path == source_id MUST be rejected without truncating evidence image!
    EXPECT_EQ(bb_apply_sector_patch(imgPath.string().c_str(), 100u, patchA, 4u, imgPath.string().c_str()), -1);
    EXPECT_EQ(readAll(imgPath), orig);
    EXPECT_EQ(bb_patch_hex_template_field(imgPath.string().c_str(), 512u, "gpt", "Last usable LBA",
                                          "200", imgPath.string().c_str()), -1);
    EXPECT_EQ(readAll(imgPath), orig);

    // 2. First valid patch succeeds and creates tamper-evident hash-chained audit log.
    ASSERT_EQ(bb_apply_sector_patch(imgPath.string().c_str(), 100u, patchA, 4u, undo1.string().c_str()), 0)
        << bb_last_error();
    const auto auditRes = forensic::VerifyAuditChainFile(undo1.string() + ".audit.log");
    EXPECT_TRUE(auditRes.ok) << auditRes.detail;
    EXPECT_GE(auditRes.entries, 1);

    // 3. Reusing an existing undo_backup_path MUST fail so original backup is never clobbered.
    EXPECT_EQ(bb_apply_sector_patch(imgPath.string().c_str(), 200u, patchB, 4u, undo1.string().c_str()), -1);
    EXPECT_EQ(bb_patch_hex_template_field(imgPath.string().c_str(), 512u, "gpt", "Last usable LBA",
                                          "200", undo1.string().c_str()), -1);
    const auto afterRejected = readAll(imgPath);
    ASSERT_EQ(afterRejected.size(), orig.size());
    EXPECT_EQ(std::memcmp(afterRejected.data() + 100u, patchA, 4u), 0);
    EXPECT_EQ(std::memcmp(afterRejected.data() + 200u, orig.data() + 200u, 4u), 0);

    // 4. Original undo1 still restores offset 100 back to exact original bytes.
    ASSERT_EQ(bb_restore_sector_patch_undo(imgPath.string().c_str(), undo1.string().c_str()), 0)
        << bb_last_error();
    EXPECT_EQ(readAll(imgPath), orig);

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(PhaseSForensics, PartitionTableRepairWritesValidPrimaryAndBackupGpt512And4Kn) {
    const auto dir = tempTestDir("gpt_repair");

    auto rd32 = [](const uint8_t* p) -> uint32_t {
        return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
    };
    auto rd64 = [](const uint8_t* p) -> uint64_t {
        uint64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= static_cast<uint64_t>(p[i]) << (8 * i);
        return v;
    };
    auto readAll = [](const std::filesystem::path& p) {
        std::ifstream f(p, std::ios::binary);
        return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)),
                                    std::istreambuf_iterator<char>());
    };
    auto verifyGptHeaderCrc = [&](const uint8_t* hdr) -> bool {
        uint8_t tmp[92]{};
        std::memcpy(tmp, hdr, 92u);
        tmp[16] = tmp[17] = tmp[18] = tmp[19] = 0u;
        return rd32(hdr + 16) == testCrc32(tmp, 92u);
    };

    // ---- Part A: 512B GPT with 5 diverse partitions & UTF-8 Turkish label ----
    {
        const auto imgPath = dir / "gpt512.raw";
        const auto undoPath = dir / "gpt512.ptundo";
        constexpr uint64_t kTotalSectors = 8192u;
        std::vector<uint8_t> orig(static_cast<size_t>(kTotalSectors * 512u), 0x5Au);
        {
            std::ofstream f(imgPath, std::ios::binary);
            f.write(reinterpret_cast<const char*>(orig.data()), static_cast<std::streamsize>(orig.size()));
        }

        const std::string plan =
            "{\"sectorSize\":512,\"candidates\":["
            "{\"startSector\":2048,\"sizeSectors\":256,\"fs\":\"EFI System\",\"label\":\"ESP\"},"
            "{\"startSector\":2304,\"sizeSectors\":512,\"fs\":\"NTFS\",\"label\":\"Yedek \xC5\x9Eirket\"},"
            "{\"startSector\":2816,\"sizeSectors\":512,\"fs\":\"APFS\",\"label\":\"Mac\"},"
            "{\"startSector\":3328,\"sizeSectors\":512,\"fs\":\"HFS+\",\"label\":\"OldMac\"},"
            "{\"startSector\":3840,\"sizeSectors\":512,\"fs\":\"EXT4\",\"label\":\"Root\"}"
            "]}";

        // Reject undo_backup_path == source_id without mutating disk!
        EXPECT_EQ(bb_apply_partition_table_repair(imgPath.string().c_str(), plan.c_str(),
                                                  imgPath.string().c_str()), -1);
        EXPECT_EQ(readAll(imgPath), orig);

        ASSERT_EQ(bb_apply_partition_table_repair(imgPath.string().c_str(), plan.c_str(),
                                                  undoPath.string().c_str()), 0)
            << bb_last_error();

        // Reject reusing existing undo file!
        EXPECT_EQ(bb_apply_partition_table_repair(imgPath.string().c_str(), plan.c_str(),
                                                  undoPath.string().c_str()), -1);

        // Verify tamper-evident audit chain.
        const auto audit = forensic::VerifyAuditChainFile(undoPath.string() + ".audit.log");
        EXPECT_TRUE(audit.ok) << audit.detail;
        EXPECT_GE(audit.entries, 1);

        const auto disk = readAll(imgPath);
        ASSERT_EQ(disk.size(), orig.size());

        // Primary GPT Header at LBA 1
        const uint8_t* pHdr = disk.data() + 512u;
        ASSERT_EQ(std::memcmp(pHdr, "EFI PART", 8), 0);
        EXPECT_EQ(rd64(pHdr + 24), 1u);
        EXPECT_EQ(rd64(pHdr + 32), kTotalSectors - 1u);
        EXPECT_EQ(rd64(pHdr + 40), 34u);
        EXPECT_EQ(rd64(pHdr + 48), kTotalSectors - 34u);
        EXPECT_EQ(rd64(pHdr + 72), 2u);
        EXPECT_EQ(rd32(pHdr + 80), 128u);
        EXPECT_EQ(rd32(pHdr + 84), 128u);
        const uint8_t* pEntries = disk.data() + 2u * 512u;
        const uint32_t expectedEntriesCrc = testCrc32(pEntries, 128u * 128u);
        EXPECT_EQ(rd32(pHdr + 88), expectedEntriesCrc);
        EXPECT_TRUE(verifyGptHeaderCrc(pHdr));

        // Backup GPT Entry Array at LBA (total - 33 .. total - 2) + Backup Header at LBA (total - 1)
        const uint8_t* bEntries = disk.data() + (kTotalSectors - 33u) * 512u;
        const uint8_t* bHdr = disk.data() + (kTotalSectors - 1u) * 512u;
        EXPECT_EQ(std::memcmp(pEntries, bEntries, 128u * 128u), 0);
        ASSERT_EQ(std::memcmp(bHdr, "EFI PART", 8), 0);
        EXPECT_EQ(rd64(bHdr + 24), kTotalSectors - 1u);
        EXPECT_EQ(rd64(bHdr + 32), 1u);
        EXPECT_EQ(rd64(bHdr + 40), 34u);
        EXPECT_EQ(rd64(bHdr + 48), kTotalSectors - 34u);
        EXPECT_EQ(std::memcmp(bHdr + 56, pHdr + 56, 16), 0);
        EXPECT_EQ(rd64(bHdr + 72), kTotalSectors - 33u);
        EXPECT_EQ(rd32(bHdr + 88), expectedEntriesCrc);
        EXPECT_TRUE(verifyGptHeaderCrc(bHdr));

        // Verify exact UEFI/Apple/Linux/MS Partition Type GUIDs (first 4 bytes LE check + full GUID)
        static constexpr uint8_t kEfiGuid[16] = {
            0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11,
            0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B
        };
        static constexpr uint8_t kMsBasicGuid[16] = {
            0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44,
            0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7
        };
        static constexpr uint8_t kApfsGuid[16] = {
            0xEF, 0x57, 0x34, 0x7C, 0x00, 0x00, 0xAA, 0x11,
            0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC
        };
        static constexpr uint8_t kHfsGuid[16] = {
            0x00, 0x53, 0x46, 0x48, 0x00, 0x00, 0xAA, 0x11,
            0xAA, 0x11, 0x00, 0x30, 0x65, 0x43, 0xEC, 0xAC
        };
        static constexpr uint8_t kLinuxGuid[16] = {
            0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47,
            0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4
        };
        EXPECT_EQ(std::memcmp(pEntries + 0 * 128u, kEfiGuid, 16), 0);
        EXPECT_EQ(std::memcmp(pEntries + 1 * 128u, kMsBasicGuid, 16), 0);
        EXPECT_EQ(std::memcmp(pEntries + 2 * 128u, kApfsGuid, 16), 0);
        EXPECT_EQ(std::memcmp(pEntries + 3 * 128u, kHfsGuid, 16), 0);
        EXPECT_EQ(std::memcmp(pEntries + 4 * 128u, kLinuxGuid, 16), 0);

        // Verify UTF-8 -> UTF-16LE encoding of "Yedek Şirket" (Ş = U+015E -> 0x5E, 0x01)
        const uint8_t* nameField = pEntries + 1 * 128u + 56u;
        const uint16_t expectedUnits[] = { 'Y','e','d','e','k',' ',0x015Eu,'i','r','k','e','t',0 };
        for (size_t i = 0; i < sizeof(expectedUnits) / sizeof(expectedUnits[0]); ++i) {
            const uint16_t got = static_cast<uint16_t>(nameField[i * 2u] | (nameField[i * 2u + 1u] << 8));
            EXPECT_EQ(got, expectedUnits[i]) << "UTF-16LE mismatch at unit " << i;
        }

        // Undo restores BOTH Primary AND Backup GPT sectors bit-for-bit!
        ASSERT_EQ(bb_restore_partition_table_undo(imgPath.string().c_str(), undoPath.string().c_str()), 0)
            << bb_last_error();
        EXPECT_EQ(readAll(imgPath), orig);
    }

    // ---- Part B: 4Kn (4096-byte sector) GPT geometry + non-clobbering of LBA 6..33 ----
    {
        const auto img4k = dir / "gpt4kn.raw";
        const auto undo4k = dir / "gpt4kn.ptundo";
        constexpr uint64_t kTotal4k = 512u; // 2 MiB in 4096-byte sectors
        std::vector<uint8_t> orig4k(static_cast<size_t>(kTotal4k * 4096u), 0xA5u);
        {
            std::ofstream f(img4k, std::ios::binary);
            f.write(reinterpret_cast<const char*>(orig4k.data()), static_cast<std::streamsize>(orig4k.size()));
        }

        const std::string plan4k =
            "{\"sectorSize\":4096,\"candidates\":["
            "{\"startSector\":64,\"sizeSectors\":128,\"fs\":\"NTFS\",\"label\":\"Data4Kn\"},"
            "{\"startSector\":200,\"sizeSectors\":128,\"fs\":\"EXT4\",\"label\":\"Linux4Kn\"}"
            "]}";

        ASSERT_EQ(bb_apply_partition_table_repair(img4k.string().c_str(), plan4k.c_str(),
                                                  undo4k.string().c_str()), 0)
            << bb_last_error();

        const auto disk4k = readAll(img4k);
        ASSERT_EQ(disk4k.size(), orig4k.size());

        // Primary GPT Header at LBA 1 (byte offset 4096): entrySectors = 4, FirstUsable = 6, LastUsable = 506
        const uint8_t* pHdr = disk4k.data() + 4096u;
        ASSERT_EQ(std::memcmp(pHdr, "EFI PART", 8), 0);
        EXPECT_EQ(rd64(pHdr + 24), 1u);
        EXPECT_EQ(rd64(pHdr + 32), kTotal4k - 1u);
        EXPECT_EQ(rd64(pHdr + 40), 6u);
        EXPECT_EQ(rd64(pHdr + 48), kTotal4k - 6u);
        EXPECT_EQ(rd64(pHdr + 72), 2u);
        const uint8_t* pEntries = disk4k.data() + 2u * 4096u;
        const uint32_t entriesCrc = testCrc32(pEntries, 128u * 128u);
        EXPECT_EQ(rd32(pHdr + 88), entriesCrc);
        EXPECT_TRUE(verifyGptHeaderCrc(pHdr));

        // LBA 6..33 (byte offsets 24576 .. 139264) MUST remain completely untouched (0xA5)!
        for (size_t off = 6u * 4096u; off < 34u * 4096u; ++off) {
            ASSERT_EQ(disk4k[off], 0xA5u) << "4Kn GPT clobbered usable data at byte offset " << off;
        }

        // Backup Entry Array at LBA (512 - 5 = 507) + Backup Header at LBA 511
        const uint8_t* bEntries = disk4k.data() + (kTotal4k - 5u) * 4096u;
        const uint8_t* bHdr = disk4k.data() + (kTotal4k - 1u) * 4096u;
        EXPECT_EQ(std::memcmp(pEntries, bEntries, 128u * 128u), 0);
        ASSERT_EQ(std::memcmp(bHdr, "EFI PART", 8), 0);
        EXPECT_EQ(rd64(bHdr + 24), kTotal4k - 1u);
        EXPECT_EQ(rd64(bHdr + 32), 1u);
        EXPECT_EQ(rd64(bHdr + 40), 6u);
        EXPECT_EQ(rd64(bHdr + 48), kTotal4k - 6u);
        EXPECT_EQ(rd64(bHdr + 72), kTotal4k - 5u);
        EXPECT_EQ(rd32(bHdr + 88), entriesCrc);
        EXPECT_TRUE(verifyGptHeaderCrc(bHdr));

        // Tampering with tail backup bytes inside BBPTUNDO v2 must fail CRC-32 check!
        {
            auto tampered = readAll(undo4k);
            ASSERT_GT(tampered.size(), 6u * 4096u + 64u);
            tampered.back() ^= 0xFFu;
            const auto badUndo = dir / "gpt4kn_bad.ptundo";
            {
                std::ofstream bf(badUndo, std::ios::binary);
                bf.write(reinterpret_cast<const char*>(tampered.data()),
                         static_cast<std::streamsize>(tampered.size()));
            }
            EXPECT_EQ(bb_restore_partition_table_undo(img4k.string().c_str(), badUndo.string().c_str()), -1);
        }

        // Valid undo restores the entire 4Kn disk (both LBA 0..5 and LBA 507..511) bit-for-bit!
        ASSERT_EQ(bb_restore_partition_table_undo(img4k.string().c_str(), undo4k.string().c_str()), 0)
            << bb_last_error();
        EXPECT_EQ(readAll(img4k), orig4k);
    }

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

namespace {

bool carvedContainsText(const std::vector<byteback::forensic::SqliteCarvedRecord>& recs,
                        const std::string& needle,
                        const char* requiredSource = nullptr) {
    for (const auto& rec : recs) {
        if (requiredSource && rec.source != requiredSource) continue;
        for (const auto& field : rec.fields) {
            if (field.find(needle) != std::string::npos) return true;
        }
    }
    return false;
}

std::vector<uint8_t> buildAppleTypedstreamBlob(const std::string& utf8Text) {
    // Real Apple NSArchiver / typedstream wire format for NSAttributedString:
    // 04 0B "streamtyped" 81 E8 03 84 01 40 84 84 84 12 "NSAttributedString" 00
    // 84 84 08 "NSObject" 00 85 92 84 84 84 08 "NSString" 01 94 84 01 '+' <len> <utf8>
    std::vector<uint8_t> b = {
        0x04u, 0x0Bu,
        's','t','r','e','a','m','t','y','p','e','d',
        0x81u, 0xE8u, 0x03u,
        0x84u, 0x01u, 0x40u,
        0x84u, 0x84u, 0x84u, 0x12u,
        'N','S','A','t','t','r','i','b','u','t','e','d','S','t','r','i','n','g', 0x00u,
        0x84u, 0x84u, 0x08u,
        'N','S','O','b','j','e','c','t', 0x00u,
        0x85u, 0x92u, 0x84u, 0x84u, 0x84u, 0x08u,
        'N','S','S','t','r','i','n','g', 0x01u,
        0x94u, 0x84u, 0x01u, 0x2Bu
    };
    const size_t n = utf8Text.size();
    if (n < 0x80u) {
        b.push_back(static_cast<uint8_t>(n));
    } else if (n <= 0xFFFFu) {
        b.push_back(0x81u);
        b.push_back(static_cast<uint8_t>(n & 0xFFu));
        b.push_back(static_cast<uint8_t>((n >> 8) & 0xFFu));
    } else {
        b.push_back(0x82u);
        b.push_back(static_cast<uint8_t>(n & 0xFFu));
        b.push_back(static_cast<uint8_t>((n >> 8) & 0xFFu));
        b.push_back(static_cast<uint8_t>((n >> 16) & 0xFFu));
        b.push_back(static_cast<uint8_t>((n >> 24) & 0xFFu));
    }
    b.insert(b.end(), utf8Text.begin(), utf8Text.end());
    const uint8_t trailer[] = {
        0x86u, 0x84u, 0x02u, 0x69u, 0x49u, 0x01u, 0x05u, 0x92u,
        0x84u, 0x84u, 0x84u, 0x0Cu,
        'N','S','D','i','c','t','i','o','n','a','r','y', 0x00u,
        0x94u, 0x84u, 0x01u, 0x69u, 0x00u, 0x86u
    };
    b.insert(b.end(), trailer, trailer + sizeof(trailer));
    return b;
}

} // namespace

TEST(PhaseSForensics, Utf16LeAndUtf16BeDeletedRecordCarving) {
    const auto dir = tempTestDir("sqlite_utf16");
    // UTF-8 bytes for "Öğrenci raporu İstanbul" and Turkish + emoji surrogate pair "ĞÜŞİÖÇ test 📱"
    const std::string turkishDeleted = "\xC3\x96\xC4\x9F" "renci raporu " "\xC4\xB0" "stanbul";
    const std::string surrogateDeleted =
        "\xC4\x9E\xC3\x9C\xC5\x9E\xC4\xB0\xC3\x96\xC3\x87" " mesaj " "\xF0\x9F\x93\xB1";

    struct EncCase {
        const char* pragma;
        uint8_t expectedHeaderCode;
        const char* fileName;
    };
    const EncCase cases[] = {
        { "PRAGMA encoding = \"UTF-16le\";", 2u, "utf16le.db" },
        { "PRAGMA encoding = \"UTF-16be\";", 3u, "utf16be.db" },
    };

    for (const auto& tc : cases) {
        const auto dbPath = dir / tc.fileName;
        sqlite3* db = nullptr;
        ASSERT_EQ(sqlite3_open(dbPath.string().c_str(), &db), SQLITE_OK);

        char* errMsg = nullptr;
        const std::string setupSql =
            std::string(tc.pragma) +
            "PRAGMA secure_delete = OFF;"
            "PRAGMA journal_mode = DELETE;"
            "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);";
        ASSERT_EQ(sqlite3_exec(db, setupSql.c_str(), nullptr, nullptr, &errMsg), SQLITE_OK)
            << (errMsg ? errMsg : "");
        if (errMsg) { sqlite3_free(errMsg); errMsg = nullptr; }

        sqlite3_stmt* ins = nullptr;
        ASSERT_EQ(sqlite3_prepare_v2(db, "INSERT INTO notes (id, body) VALUES (?, ?);", -1, &ins, nullptr),
                  SQLITE_OK);
        auto insertRow = [&](int id, const std::string& body) {
            sqlite3_reset(ins);
            sqlite3_clear_bindings(ins);
            sqlite3_bind_int(ins, 1, id);
            sqlite3_bind_text(ins, 2, body.c_str(), static_cast<int>(body.size()), SQLITE_TRANSIENT);
            ASSERT_EQ(sqlite3_step(ins), SQLITE_DONE);
        };
        insertRow(1, "LiveUtf16RowAlpha");
        insertRow(2, turkishDeleted);      // Middle row -> deleted into freeblock
        insertRow(3, "LiveUtf16RowOmega");
        insertRow(4, surrogateDeleted);    // Top row -> deleted into unallocated space
        sqlite3_finalize(ins);

        ASSERT_EQ(sqlite3_exec(db, "DELETE FROM notes WHERE id = 2; DELETE FROM notes WHERE id = 4;",
                               nullptr, nullptr, &errMsg), SQLITE_OK)
            << (errMsg ? errMsg : "");
        if (errMsg) { sqlite3_free(errMsg); errMsg = nullptr; }
        sqlite3_close(db);

        // Verify SQLite really wrote encoding code 2 (UTF-16LE) or 3 (UTF-16BE) at header bytes 56..59.
        uint8_t hdr[100]{};
        {
            std::ifstream f(dbPath, std::ios::binary);
            f.read(reinterpret_cast<char*>(hdr), sizeof(hdr));
            ASSERT_EQ(f.gcount(), 100);
        }
        EXPECT_EQ(hdr[59], tc.expectedHeaderCode) << tc.fileName;

        const auto carved = byteback::forensic::carveSqliteDeletedRecords(dbPath.string());
        EXPECT_TRUE(carvedContainsText(carved, turkishDeleted))
            << "Failed to recover Turkish UTF-16 text from " << tc.fileName;
        EXPECT_TRUE(carvedContainsText(carved, surrogateDeleted))
            << "Failed to recover UTF-16 surrogate pair text from " << tc.fileName;
        EXPECT_FALSE(carvedContainsText(carved, "LiveUtf16RowAlpha")) << tc.fileName;
        EXPECT_FALSE(carvedContainsText(carved, "LiveUtf16RowOmega")) << tc.fileName;
    }

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(PhaseSForensics, OverflowPageDeletedLongMessageRecovery) {
    const auto dir = tempTestDir("sqlite_overflow");

    // Build >3500-byte messages so page_size=1024 (U-35 = 989) forces 3+ overflow pages.
    std::string longMsgA = "OVERFLOW_PREFIX_ALPHA_2026_";
    for (int i = 0; i < 120; ++i) {
        longMsgA += "OverflowPayloadSegmentNumber_" + std::to_string(1000 + i) + "_";
    }
    longMsgA += "_OVERFLOW_TAIL_OMEGA_9999";
    ASSERT_GT(longMsgA.size(), 3500u);

    // Subtest A: Unallocated-space deletion (fresh DB where overflow #1 becomes freelist trunk).
    {
        const auto dbPath = dir / "overflow_unalloc.db";
        sqlite3* db = nullptr;
        ASSERT_EQ(sqlite3_open(dbPath.string().c_str(), &db), SQLITE_OK);
        char* errMsg = nullptr;
        const char* initSql =
            "PRAGMA page_size = 1024;"
            "PRAGMA secure_delete = OFF;"
            "PRAGMA journal_mode = DELETE;"
            "CREATE TABLE long_msgs (id INTEGER PRIMARY KEY, body TEXT);";
        ASSERT_EQ(sqlite3_exec(db, initSql, nullptr, nullptr, &errMsg), SQLITE_OK)
            << (errMsg ? errMsg : "");
        if (errMsg) { sqlite3_free(errMsg); errMsg = nullptr; }

        sqlite3_stmt* ins = nullptr;
        ASSERT_EQ(sqlite3_prepare_v2(db, "INSERT INTO long_msgs VALUES (1, ?);", -1, &ins, nullptr),
                  SQLITE_OK);
        sqlite3_bind_text(ins, 1, longMsgA.c_str(), static_cast<int>(longMsgA.size()), SQLITE_TRANSIENT);
        ASSERT_EQ(sqlite3_step(ins), SQLITE_DONE);
        sqlite3_finalize(ins);

        ASSERT_EQ(sqlite3_exec(db, "DELETE FROM long_msgs WHERE id = 1;", nullptr, nullptr, &errMsg),
                  SQLITE_OK) << (errMsg ? errMsg : "");
        if (errMsg) { sqlite3_free(errMsg); errMsg = nullptr; }
        sqlite3_close(db);

        ASSERT_GE(std::filesystem::file_size(dbPath), 4096u);
        const auto carved = byteback::forensic::carveSqliteDeletedRecords(dbPath.string());
        bool foundComplete = false;
        for (const auto& rec : carved) {
            for (const auto& f : rec.fields) {
                if (f.find("OVERFLOW_PREFIX_ALPHA_2026_") != std::string::npos &&
                    f.find("_OVERFLOW_TAIL_OMEGA_9999") != std::string::npos) {
                    foundComplete = true;
                }
            }
        }
        EXPECT_TRUE(foundComplete)
            << "Expected overflow chain reassembly to recover BOTH prefix and tail in one record";
    }

    // Subtest B: Freeblock deletion with intact freelist-leaf overflow chain (exact bit-for-bit match).
    {
        std::string longMsgB = "FREEBLOCK_OV_PREFIX_7733_";
        for (int i = 0; i < 140; ++i) {
            longMsgB += "FreeblockOverflowChunk_" + std::to_string(2000 + i) + "_";
        }
        longMsgB += "_FREEBLOCK_OV_TAIL_6644";
        ASSERT_GT(longMsgB.size(), 3500u);

        const auto dbPath = dir / "overflow_freeblock.db";
        sqlite3* db = nullptr;
        ASSERT_EQ(sqlite3_open(dbPath.string().c_str(), &db), SQLITE_OK);
        char* errMsg = nullptr;
        const char* initSql =
            "PRAGMA page_size = 1024;"
            "PRAGMA secure_delete = OFF;"
            "PRAGMA journal_mode = DELETE;"
            "CREATE TABLE long_msgs (id INTEGER PRIMARY KEY, body TEXT);"
            "CREATE TABLE seed_freelist (x TEXT);"
            "INSERT INTO seed_freelist VALUES ('SeedFreelistTrunkEntry');";
        ASSERT_EQ(sqlite3_exec(db, initSql, nullptr, nullptr, &errMsg), SQLITE_OK)
            << (errMsg ? errMsg : "");
        if (errMsg) { sqlite3_free(errMsg); errMsg = nullptr; }

        sqlite3_stmt* ins = nullptr;
        ASSERT_EQ(sqlite3_prepare_v2(db, "INSERT INTO long_msgs VALUES (?, ?);", -1, &ins, nullptr),
                  SQLITE_OK);
        sqlite3_bind_int(ins, 1, 1);
        sqlite3_bind_text(ins, 2, longMsgB.c_str(), static_cast<int>(longMsgB.size()), SQLITE_TRANSIENT);
        ASSERT_EQ(sqlite3_step(ins), SQLITE_DONE);

        sqlite3_reset(ins);
        sqlite3_clear_bindings(ins);
        sqlite3_bind_int(ins, 1, 2);
        sqlite3_bind_text(ins, 2, "KEEP_LIVE_SHORT_ROW_2026", -1, SQLITE_TRANSIENT);
        ASSERT_EQ(sqlite3_step(ins), SQLITE_DONE);
        sqlite3_finalize(ins);

        // Drop seed_freelist AFTER inserting longMsgB so a freelist trunk already exists
        // when DELETE frees longMsgB's overflow pages (keeping every overflow page unmodified).
        ASSERT_EQ(sqlite3_exec(db, "DROP TABLE seed_freelist; DELETE FROM long_msgs WHERE id = 1;",
                               nullptr, nullptr, &errMsg), SQLITE_OK)
            << (errMsg ? errMsg : "");
        if (errMsg) { sqlite3_free(errMsg); errMsg = nullptr; }
        sqlite3_close(db);

        const auto carved = byteback::forensic::carveSqliteDeletedRecords(dbPath.string());
        bool foundExact = false;
        for (const auto& rec : carved) {
            for (const auto& f : rec.fields) {
                if (f == longMsgB) foundExact = true;
            }
        }
        EXPECT_TRUE(foundExact)
            << "Expected exact bit-for-bit freeblock + overflow chain recovery";
        EXPECT_FALSE(carvedContainsText(carved, "KEEP_LIVE_SHORT_ROW_2026"));
    }

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(PhaseSForensics, WalLiveRowsNeverReportedAsDeletedAndDeletedWalRowRecovered) {
    const auto dir = tempTestDir("sqlite_wal_live");
    const auto dbPath = dir / "wal_forensics.db";
    const auto walPath = std::filesystem::path(dbPath.string() + "-wal");

    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open(dbPath.string().c_str(), &db), SQLITE_OK);
    char* errMsg = nullptr;
    const char* initSql =
        "PRAGMA journal_mode = WAL;"
        "PRAGMA wal_autocheckpoint = 0;"
        "PRAGMA secure_delete = OFF;"
        "CREATE TABLE messages (id INTEGER PRIMARY KEY, body TEXT);"
        "INSERT INTO messages VALUES (1, 'LIVE_KEEP_MESSAGE');"
        "INSERT INTO messages VALUES (2, 'WILL_BE_DELETED_SECRET');";
    ASSERT_EQ(sqlite3_exec(db, initSql, nullptr, nullptr, &errMsg), SQLITE_OK)
        << (errMsg ? errMsg : "");
    if (errMsg) { sqlite3_free(errMsg); errMsg = nullptr; }

    // Keep connection open so SQLite does NOT checkpoint/remove the uncheckpointed -wal file.
    ASSERT_TRUE(std::filesystem::exists(walPath));
    ASSERT_GT(std::filesystem::file_size(walPath), 32u);

    // Phase 1: Both rows are live in WAL -> NEITHER may be falsely reported as deleted!
    const auto beforeDelete = byteback::forensic::carveSqliteDeletedRecords(dbPath.string());
    EXPECT_FALSE(carvedContainsText(beforeDelete, "LIVE_KEEP_MESSAGE"));
    EXPECT_FALSE(carvedContainsText(beforeDelete, "WILL_BE_DELETED_SECRET"));

    // Phase 2: Delete row 2 in a second uncheckpointed WAL commit.
    ASSERT_EQ(sqlite3_exec(db, "DELETE FROM messages WHERE id = 2;", nullptr, nullptr, &errMsg),
              SQLITE_OK) << (errMsg ? errMsg : "");
    if (errMsg) { sqlite3_free(errMsg); errMsg = nullptr; }

    const auto afterDelete = byteback::forensic::carveSqliteDeletedRecords(dbPath.string());
    EXPECT_TRUE(carvedContainsText(afterDelete, "WILL_BE_DELETED_SECRET", "wal"));
    EXPECT_FALSE(carvedContainsText(afterDelete, "LIVE_KEEP_MESSAGE"));

    sqlite3_close(db);
    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(PhaseSForensics, CorruptWalChecksumRejected) {
    const auto dir = tempTestDir("sqlite_wal_corrupt");
    const auto srcDb = dir / "src.db";
    const auto srcWal = std::filesystem::path(srcDb.string() + "-wal");

    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open(srcDb.string().c_str(), &db), SQLITE_OK);
    char* errMsg = nullptr;
    const char* initSql =
        "PRAGMA page_size = 4096;"
        "PRAGMA journal_mode = WAL;"
        "PRAGMA wal_autocheckpoint = 0;"
        "PRAGMA secure_delete = OFF;"
        "CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);"
        "INSERT INTO notes VALUES (1, 'WAL_LIVE_ANCHOR_ROW');"
        "INSERT INTO notes VALUES (2, 'WAL_SECRET_CORRUPT_CHECK');"
        "DELETE FROM notes WHERE id = 2;";
    ASSERT_EQ(sqlite3_exec(db, initSql, nullptr, nullptr, &errMsg), SQLITE_OK)
        << (errMsg ? errMsg : "");
    if (errMsg) { sqlite3_free(errMsg); errMsg = nullptr; }

    ASSERT_TRUE(std::filesystem::exists(srcWal));
    const auto readBytes = [](const std::filesystem::path& p) {
        std::ifstream f(p, std::ios::binary);
        return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)),
                                    std::istreambuf_iterator<char>());
    };
    const auto writeBytes = [](const std::filesystem::path& p, const std::vector<uint8_t>& data) {
        std::ofstream f(p, std::ios::binary);
        f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    };

    const auto origDbBytes = readBytes(srcDb);
    const auto origWalBytes = readBytes(srcWal);
    sqlite3_close(db);

    constexpr size_t kFrameSize = 24u + 4096u;
    ASSERT_GE(origWalBytes.size(), 32u + 2u * kFrameSize);
    const size_t frameCount = (origWalBytes.size() - 32u) / kFrameSize;
    ASSERT_GE(frameCount, 2u);

    // Sanity check: unmodified WAL snapshot recovers deleted secret cleanly.
    {
        const auto goodDb = dir / "good.db";
        writeBytes(goodDb, origDbBytes);
        writeBytes(std::filesystem::path(goodDb.string() + "-wal"), origWalBytes);
        const auto carved = byteback::forensic::carveSqliteDeletedRecords(goodDb.string());
        EXPECT_TRUE(carvedContainsText(carved, "WAL_SECRET_CORRUPT_CHECK", "wal"));
        EXPECT_FALSE(carvedContainsText(carved, "WAL_LIVE_ANCHOR_ROW"));
    }

    // 1. Corrupt WAL header checksum -> entire WAL rejected cleanly.
    {
        const auto badHdrDb = dir / "bad_hdr.db";
        auto badWal = origWalBytes;
        badWal[24u] ^= 0xFFu;
        writeBytes(badHdrDb, origDbBytes);
        writeBytes(std::filesystem::path(badHdrDb.string() + "-wal"), badWal);
        const auto carved = byteback::forensic::carveSqliteDeletedRecords(badHdrDb.string());
        EXPECT_TRUE(carved.empty());
    }

    // 2. Corrupt frame 0 checksum -> invalid frame chain rejected cleanly without garbage output.
    {
        const auto badFrame0Db = dir / "bad_frame0.db";
        auto badWal = origWalBytes;
        badWal[32u + 16u] ^= 0xFFu;
        writeBytes(badFrame0Db, origDbBytes);
        writeBytes(std::filesystem::path(badFrame0Db.string() + "-wal"), badWal);
        const auto carved = byteback::forensic::carveSqliteDeletedRecords(badFrame0Db.string());
        EXPECT_TRUE(carved.empty());
    }

    // 3. Corrupt the final delete-commit frame checksum -> corrupt frame rejected, live rows unaffected.
    {
        const auto badLastDb = dir / "bad_last.db";
        auto badWal = origWalBytes;
        const size_t lastFrameOff = 32u + (frameCount - 1u) * kFrameSize;
        badWal[lastFrameOff + 16u] ^= 0xFFu;
        writeBytes(badLastDb, origDbBytes);
        writeBytes(std::filesystem::path(badLastDb.string() + "-wal"), badWal);
        const auto carved = byteback::forensic::carveSqliteDeletedRecords(badLastDb.string());
        EXPECT_FALSE(carvedContainsText(carved, "WAL_SECRET_CORRUPT_CHECK"));
        EXPECT_FALSE(carvedContainsText(carved, "WAL_LIVE_ANCHOR_ROW"));
    }

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(PhaseSForensics, Ios16AttributedBodyTypedstreamExtraction) {
    const auto dir = tempTestDir("ios16_typedstream");
    const auto dbPath = dir / "sms.db";

    // Short (<128 byte tag) and long (>128 byte 0x81 LE16 tag) UTF-8 strings with Turkish characters.
    const std::string shortMsg =
        "iOS 17 k" "\xC4\xB1" "sa mesaj " "\xC4\xB0" "stanbul";
    const std::string longMsg =
        "iOS 18 uzun attributedBody mesaj" "\xC4\xB1" ": " +
        std::string(150u, 'B') +
        " sonu " "\xC5\x9E\xC4\x9E\xC3\x9C";
    ASSERT_LT(shortMsg.size(), 128u);
    ASSERT_GT(longMsg.size(), 128u);

    const auto shortBlob = buildAppleTypedstreamBlob(shortMsg);
    const auto longBlob = buildAppleTypedstreamBlob(longMsg);

    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open(dbPath.string().c_str(), &db), SQLITE_OK);
    char* errMsg = nullptr;
    const char* initSql =
        "PRAGMA secure_delete = OFF;"
        "CREATE TABLE handle (ROWID INTEGER PRIMARY KEY, id TEXT);"
        "CREATE TABLE message (ROWID INTEGER PRIMARY KEY, handle_id INTEGER, text TEXT, "
        "attributedBody BLOB, date INTEGER, is_from_me INTEGER);"
        "INSERT INTO handle VALUES (1, '+905551112233');";
    ASSERT_EQ(sqlite3_exec(db, initSql, nullptr, nullptr, &errMsg), SQLITE_OK)
        << (errMsg ? errMsg : "");
    if (errMsg) { sqlite3_free(errMsg); errMsg = nullptr; }

    sqlite3_stmt* ins = nullptr;
    ASSERT_EQ(sqlite3_prepare_v2(
        db, "INSERT INTO message (ROWID, handle_id, text, attributedBody, date, is_from_me) "
            "VALUES (?, 1, NULL, ?, ?, ?);", -1, &ins, nullptr), SQLITE_OK);

    sqlite3_bind_int(ins, 1, 1);
    sqlite3_bind_blob(ins, 2, shortBlob.data(), static_cast<int>(shortBlob.size()), SQLITE_TRANSIENT);
    sqlite3_bind_int64(ins, 3, 720000001);
    sqlite3_bind_int(ins, 4, 0);
    ASSERT_EQ(sqlite3_step(ins), SQLITE_DONE);

    sqlite3_reset(ins);
    sqlite3_clear_bindings(ins);
    sqlite3_bind_int(ins, 1, 2);
    sqlite3_bind_blob(ins, 2, longBlob.data(), static_cast<int>(longBlob.size()), SQLITE_TRANSIENT);
    sqlite3_bind_int64(ins, 3, 720000002);
    sqlite3_bind_int(ins, 4, 1);
    ASSERT_EQ(sqlite3_step(ins), SQLITE_DONE);
    sqlite3_finalize(ins);
    sqlite3_close(db);

    byteback::forensic::MobileArtifactSummary summary;
    std::string err;
    ASSERT_TRUE(byteback::forensic::extractMobileArtifacts(dbPath.string(), summary, err)) << err;
    EXPECT_EQ(summary.kind, "ios_sms");
    EXPECT_EQ(summary.liveCount, 2u);
    EXPECT_NE(summary.json.find(shortMsg), std::string::npos);
    EXPECT_NE(summary.json.find(longMsg), std::string::npos);
    EXPECT_NE(summary.json.find("+905551112233"), std::string::npos);

    // Negative / malformed typedstream boundary checks
    const uint8_t notTypedstream[] = { 'b','p','l','i','s','t','0','0', 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    EXPECT_TRUE(byteback::forensic::extractAppleTypedstreamText(notTypedstream, sizeof(notTypedstream)).empty());

    auto truncatedBlob = longBlob;
    truncatedBlob.resize(80u); // claims >128 bytes via 0x81 tag, but truncated!
    EXPECT_TRUE(byteback::forensic::extractAppleTypedstreamText(truncatedBlob.data(), truncatedBlob.size()).empty());

    const std::string badUtf8Payload("\xFF\xFE\x00" "BadUtf8Payload", 17u);
    const auto badUtf8Blob = buildAppleTypedstreamBlob(badUtf8Payload);
    EXPECT_TRUE(byteback::forensic::extractAppleTypedstreamText(badUtf8Blob.data(), badUtf8Blob.size()).empty());

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}

TEST(PhaseSForensics, ModernAndroidWhatsAppMessageChatJidSchema) {
    const auto dir = tempTestDir("wa_android_modern");
    const auto dbPath = dir / "msgstore.db";

    sqlite3* db = nullptr;
    ASSERT_EQ(sqlite3_open(dbPath.string().c_str(), &db), SQLITE_OK);
    char* errMsg = nullptr;
    const char* initSql =
        "PRAGMA secure_delete = OFF;"
        "PRAGMA journal_mode = DELETE;"
        "CREATE TABLE jid (_id INTEGER PRIMARY KEY, raw_string TEXT);"
        "CREATE TABLE chat (_id INTEGER PRIMARY KEY, jid_row_id INTEGER);"
        "CREATE TABLE message (_id INTEGER PRIMARY KEY, chat_row_id INTEGER, from_me INTEGER, "
        "timestamp INTEGER, text_data TEXT);"
        "INSERT INTO jid VALUES (1, '905554443322@s.whatsapp.net');"
        "INSERT INTO chat VALUES (1, 1);"
        "INSERT INTO message VALUES (1, 1, 0, 1730000001000, 'ModernWhatsAppLiveIncoming');"
        "INSERT INTO message VALUES (2, 1, 1, 1730000002000, 'ModernWhatsAppDeletedSecret2026');"
        "INSERT INTO message VALUES (3, 1, 1, 1730000003000, 'ModernWhatsAppLiveOutgoing');"
        "DELETE FROM message WHERE _id = 2;";
    ASSERT_EQ(sqlite3_exec(db, initSql, nullptr, nullptr, &errMsg), SQLITE_OK)
        << (errMsg ? errMsg : "");
    if (errMsg) { sqlite3_free(errMsg); errMsg = nullptr; }
    sqlite3_close(db);

    byteback::forensic::MobileArtifactSummary summary;
    std::string err;
    ASSERT_TRUE(byteback::forensic::extractMobileArtifacts(dbPath.string(), summary, err)) << err;

    EXPECT_EQ(summary.kind, "whatsapp_android");
    EXPECT_EQ(summary.liveCount, 2u);
    EXPECT_GE(summary.deletedCount, 1u);
    EXPECT_NE(summary.json.find("905554443322@s.whatsapp.net"), std::string::npos);
    EXPECT_NE(summary.json.find("ModernWhatsAppLiveIncoming"), std::string::npos);
    EXPECT_NE(summary.json.find("ModernWhatsAppLiveOutgoing"), std::string::npos);
    EXPECT_NE(summary.json.find("\"outgoing\":false"), std::string::npos);
    EXPECT_NE(summary.json.find("\"outgoing\":true"), std::string::npos);
    EXPECT_NE(summary.json.find("ModernWhatsAppDeletedSecret2026"), std::string::npos);

    // Live rows must NOT be falsely reported as deleted.
    const auto carved = byteback::forensic::carveSqliteDeletedRecords(dbPath.string());
    EXPECT_TRUE(carvedContainsText(carved, "ModernWhatsAppDeletedSecret2026"));
    EXPECT_FALSE(carvedContainsText(carved, "ModernWhatsAppLiveIncoming"));
    EXPECT_FALSE(carvedContainsText(carved, "ModernWhatsAppLiveOutgoing"));

    std::error_code ec;
    std::filesystem::remove_all(dir, ec);
}
