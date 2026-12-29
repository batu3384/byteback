#include "byteback_api.h"
#include "byteback_io.h"
#include "crypto/byteback_aes_kwp.h"
#include "fs/ios_backup.h"
#include "fs/iso9660_parser.h"
#include "fs/android_source.h"
#include "io/network_source.h"
#include "test_temp_path.h"
#include "zlib.h"
#include "../../third_party/sqlite3.h"

#include <gtest/gtest.h>
#include <mbedtls/aes.h>
#include <mbedtls/pkcs5.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;

namespace {

std::vector<uint8_t> readAllBytes(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(f)),
                                std::istreambuf_iterator<char>());
}

void writeFileBytes(const fs::path& p, const std::vector<uint8_t>& data) {
    fs::create_directories(p.parent_path());
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    ASSERT_TRUE(f.good());
}

void writeTextFile(const fs::path& p, const std::string& txt) {
    fs::create_directories(p.parent_path());
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    f.write(txt.data(), static_cast<std::streamsize>(txt.size()));
    ASSERT_TRUE(f.good());
}

} // namespace

TEST(MobileNetworkSources, IosBackupDiscoveryScanAndByteExactRecovery) {
    const fs::path root = bytebackTestTemp("bb_ios_root", "");
    const fs::path backupDir = root / "00008110-001234567890001E";
    const fs::path dbPath = bytebackTestTemp("bb_ios_scan", ".db");
    const fs::path outDir = bytebackTestTemp("bb_ios_recover", "");
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::remove(dbPath, ec);
    fs::remove_all(outDir, ec);
    fs::create_directories(backupDir);
    fs::create_directories(outDir);

    writeTextFile(backupDir / "Info.plist",
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<plist version=\"1.0\"><dict>\n"
        "<key>Device Name</key><string>Test iPhone 16 Pro</string>\n"
        "<key>Product Type</key><string>iPhone17,1</string>\n"
        "<key>Product Version</key><string>18.2</string>\n"
        "<key>Serial Number</key><string>TESTSERIAL01</string>\n"
        "</dict></plist>\n");
    writeTextFile(backupDir / "Manifest.plist",
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<plist version=\"1.0\"><dict><key>IsEncrypted</key><false/></dict></plist>\n");

    const std::string fileId = "ab1234567890abcdef1234567890abcdef123456";
    // Build a structurally valid minimal JPEG (SOI + DQT + SOF0 + DHT + SOS + scan + EOI).
    std::vector<uint8_t> payload = {
        0xFF, 0xD8, // SOI
        0xFF, 0xDB, 0x00, 0x43, 0x00 // DQT (67 bytes)
    };
    payload.insert(payload.end(), 64, 16);
    const uint8_t sof0[] = {0xFF, 0xC0, 0x00, 0x0B, 8, 0, 8, 0, 8, 1, 1, 0x11, 0};
    payload.insert(payload.end(), std::begin(sof0), std::end(sof0));
    const uint8_t dht[] = {0xFF, 0xC4, 0x00, 0x14, 0x00, 1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0};
    payload.insert(payload.end(), std::begin(dht), std::end(dht));
    const uint8_t sos[] = {0xFF, 0xDA, 0x00, 0x08, 1, 1, 0x00, 0, 63, 0};
    payload.insert(payload.end(), std::begin(sos), std::end(sos));
    for (int i = 0; i < 3000; ++i) payload.push_back(static_cast<uint8_t>(0x11 + (i % 0x70)));
    payload.push_back(0xFF);
    payload.push_back(0xD9); // EOI
    writeFileBytes(backupDir / "ab" / fileId, payload);

    sqlite3* mdb = nullptr;
    ASSERT_EQ(sqlite3_open((backupDir / "Manifest.db").u8string().c_str(), &mdb), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(mdb,
        "CREATE TABLE Files(fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB);"
        "INSERT INTO Files VALUES('ab1234567890abcdef1234567890abcdef123456','CameraRollDomain','Media/DCIM/100APPLE/IMG_0001.JPG',1,NULL);",
        nullptr, nullptr, nullptr), SQLITE_OK);
    sqlite3_close(mdb);

    // 1. Auto-discovery parses plist metadata & Manifest.db counts.
    const auto found = byteback::discoverIosBackups({root.u8string()});
    ASSERT_EQ(found.size(), 1u);
    EXPECT_EQ(found[0].deviceName, "Test iPhone 16 Pro");
    EXPECT_EQ(found[0].iosVersion, "18.2");
    EXPECT_FALSE(found[0].encrypted);
    EXPECT_EQ(found[0].fileCount, 1u);

    // 2. End-to-end scan through bb_scan_create("iosbackup:<dir>").
    const std::string dbPathStr = dbPath.u8string();
    bb_scan_options opts{};
    opts.source_id = found[0].id.c_str();
    opts.db_path = dbPathStr.c_str();
    bb_scan_session* s = bb_scan_create(&opts);
    ASSERT_NE(s, nullptr) << bb_last_error();

    std::atomic<bool> done{false};
    auto onEv = [](bb_scan_event_kind, const char*, void* u) {
        static_cast<std::atomic<bool>*>(u)->store(true);
    };
    ASSERT_EQ(bb_scan_start(s, nullptr, nullptr, onEv, &done), 0) << bb_last_error();
    for (int i = 0; i < 400 && !done.load(); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    ASSERT_TRUE(done.load());

    bb_file_filter flt{};
    flt.status = BB_STATUS_ALL;
    bb_file_entry_ex rows[8]{};
    uint32_t n = 0, gen = 0;
    ASSERT_EQ(bb_query_files_ex(s, &flt, 0, 8, rows, &n, &gen), 0) << bb_last_error();
    const bb_file_entry_ex* imgRow = nullptr;
    for (uint32_t i = 0; i < n; ++i) {
        if (std::strcmp(rows[i].base.name, "IMG_0001.JPG") == 0) {
            imgRow = &rows[i];
            break;
        }
    }
    ASSERT_NE(imgRow, nullptr) << "IMG_0001.JPG not found in scanned iOS backup";
    EXPECT_EQ(imgRow->base.size_bytes, payload.size());
    EXPECT_NE(std::string(imgRow->base.path).find("CameraRollDomain/Media/DCIM/100APPLE/IMG_0001.JPG"),
              std::string::npos);

    // 3. Recover file from virtual iOS backup volume and verify byte-exact content.
    struct RecState {
        std::atomic<bool> finished{false};
        std::string recoveredPath;
        std::string lastErr;
        int lastStatus = -1;
        int okCount = 0;
    } rec;
    auto onRec = [](const bb_recover_result* r, void* u) {
        auto* st = static_cast<RecState*>(u);
        if (r) {
            st->lastStatus = static_cast<int>(r->status);
            st->lastErr = r->error;
            if (r->status == BB_RECOVER_OK) {
                st->recoveredPath = r->path;
                ++st->okCount;
            }
        }
        st->finished.store(true);
    };
    const uint64_t fid = imgRow->base.file_id;
    ASSERT_EQ(bb_recover_files(s, &fid, 1, outDir.u8string().c_str(), nullptr, onRec, &rec), 0)
        << bb_last_error();
    for (int i = 0; i < 400 && !rec.finished.load(); ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    ASSERT_EQ(rec.okCount, 1) << "status=" << rec.lastStatus << " err=" << rec.lastErr;
    const auto recoveredBytes = readAllBytes(fs::u8path(rec.recoveredPath));
    EXPECT_EQ(recoveredBytes, payload);

    bb_scan_destroy(s);

    // 4. Encrypted backup must refuse cleanly.
    writeTextFile(backupDir / "Manifest.plist",
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<plist version=\"1.0\"><dict><key>IsEncrypted</key><true/></dict></plist>\n");
    std::string err;
    EXPECT_EQ(byteback::assembleIosBackupVolume(backupDir.u8string(), err), nullptr);
    EXPECT_NE(err.find("encrypted"), std::string::npos);

    fs::remove_all(root, ec);
    fs::remove(dbPath, ec);
    fs::remove_all(outDir, ec);
}

TEST(MobileNetworkSources, AndroidLogicalFolderScanAndNetworkUriNormalize) {
    const fs::path androidDir = bytebackTestTemp("bb_android_pull", "");
    const fs::path dbPath = bytebackTestTemp("bb_android_scan", ".db");
    std::error_code ec;
    fs::remove_all(androidDir, ec);
    fs::remove(dbPath, ec);
    std::vector<uint8_t> note = {'H', 'e', 'l', 'l', 'o', ' ', 'A', 'n', 'd', 'r', 'o', 'i', 'd', '!'};
    writeFileBytes(androidDir / "DCIM" / "Camera" / "note.txt", note);

    const std::string srcId = "android:" + androidDir.u8string();
    const std::string dbPathStr = dbPath.u8string();
    bb_scan_options opts{};
    opts.source_id = srcId.c_str();
    opts.db_path = dbPathStr.c_str();
    bb_scan_session* s = bb_scan_create(&opts);
    ASSERT_NE(s, nullptr) << bb_last_error();

    std::atomic<bool> done{false};
    auto onEv = [](bb_scan_event_kind, const char*, void* u) {
        static_cast<std::atomic<bool>*>(u)->store(true);
    };
    ASSERT_EQ(bb_scan_start(s, nullptr, nullptr, onEv, &done), 0);
    for (int i = 0; i < 400 && !done.load(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    ASSERT_TRUE(done.load());

    bb_file_filter flt{};
    flt.status = BB_STATUS_ALL;
    bb_file_entry_ex rows[8]{};
    uint32_t n = 0, gen = 0;
    ASSERT_EQ(bb_query_files_ex(s, &flt, 0, 8, rows, &n, &gen), 0);
    const bb_file_entry_ex* noteRow = nullptr;
    for (uint32_t i = 0; i < n; ++i) {
        if (std::strcmp(rows[i].base.name, "note.txt") == 0) {
            noteRow = &rows[i];
            break;
        }
    }
    ASSERT_NE(noteRow, nullptr) << "note.txt not found in scanned Android backup";
    EXPECT_EQ(noteRow->base.size_bytes, note.size());
    bb_scan_destroy(s);

    // Network SMB URI normalization + mobile source listing smoke test.
    EXPECT_EQ(byteback::normalizeNetworkImageUri("smb://nas01/evidence/disk.dd"),
              "\\\\nas01\\evidence\\disk.dd");
    EXPECT_EQ(byteback::normalizeNetworkImageUri("C:\\local\\disk.dd"),
              "C:\\local\\disk.dd");

    int mobileCount = 0;
    const int rc = bb_list_mobile_sources([](const bb_drive_info*, void* u) {
        ++(*static_cast<int*>(u));
    }, &mobileCount);
    EXPECT_GE(rc, 0);

    fs::remove_all(androidDir, ec);
    fs::remove(dbPath, ec);
}

TEST(MobileNetworkSources, EncryptedIosBackupKeybagUnlockAndByteExactRecovery) {
    auto b64Encode = [](const std::vector<uint8_t>& in) -> std::string {
        static const char kTbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        std::string out;
        for (size_t i = 0; i < in.size(); i += 3) {
            const uint32_t v = (static_cast<uint32_t>(in[i]) << 16) |
                               (i + 1 < in.size() ? static_cast<uint32_t>(in[i + 1]) << 8 : 0u) |
                               (i + 2 < in.size() ? static_cast<uint32_t>(in[i + 2]) : 0u);
            out.push_back(kTbl[(v >> 18) & 63]);
            out.push_back(kTbl[(v >> 12) & 63]);
            out.push_back(i + 1 < in.size() ? kTbl[(v >> 6) & 63] : '=');
            out.push_back(i + 2 < in.size() ? kTbl[v & 63] : '=');
        }
        return out;
    };
    auto appendTlv = [](std::vector<uint8_t>& out, const char tag[4], const std::vector<uint8_t>& val) {
        out.insert(out.end(), tag, tag + 4);
        const uint32_t len = static_cast<uint32_t>(val.size());
        out.push_back((len >> 24) & 0xFF); out.push_back((len >> 16) & 0xFF);
        out.push_back((len >> 8) & 0xFF);  out.push_back(len & 0xFF);
        out.insert(out.end(), val.begin(), val.end());
    };
    auto u32beVec = [](uint32_t v) -> std::vector<uint8_t> {
        return {static_cast<uint8_t>(v >> 24), static_cast<uint8_t>(v >> 16),
                static_cast<uint8_t>(v >> 8), static_cast<uint8_t>(v)};
    };
    auto aesCbcEncryptZeroIv = [](const uint8_t key[32], const std::vector<uint8_t>& pt) -> std::vector<uint8_t> {
        const size_t pad = 16 - (pt.size() % 16);
        std::vector<uint8_t> padded = pt;
        padded.insert(padded.end(), pad, static_cast<uint8_t>(pad));
        std::vector<uint8_t> ct(padded.size(), 0);
        uint8_t iv[16]{};
        mbedtls_aes_context aes;
        mbedtls_aes_init(&aes);
        mbedtls_aes_setkey_enc(&aes, key, 256);
        mbedtls_aes_crypt_cbc(&aes, MBEDTLS_AES_ENCRYPT, padded.size(), iv, padded.data(), ct.data());
        mbedtls_aes_free(&aes);
        return ct;
    };
    // Build minimal bplist00 flat dict { "EncryptionKey": data(44), "Size": int(plainSize) }
    auto buildMbFileBplist = [](const std::vector<uint8_t>& encKey44, uint64_t plainSize) -> std::vector<uint8_t> {
        std::vector<uint8_t> b;
        const char hdr[8] = {'b','p','l','i','s','t','0','0'};
        b.insert(b.end(), hdr, hdr + 8);
        std::vector<uint16_t> offs;
        // obj 0: dict(2 entries) -> keys (1, 2), vals (3, 4)
        offs.push_back(static_cast<uint16_t>(b.size()));
        b.insert(b.end(), {0xD2, 1, 2, 3, 4});
        // obj 1: "EncryptionKey" (13 bytes)
        offs.push_back(static_cast<uint16_t>(b.size()));
        b.push_back(0x5D);
        const std::string k1 = "EncryptionKey";
        b.insert(b.end(), k1.begin(), k1.end());
        // obj 2: "Size" (4 bytes)
        offs.push_back(static_cast<uint16_t>(b.size()));
        b.push_back(0x54);
        const std::string k2 = "Size";
        b.insert(b.end(), k2.begin(), k2.end());
        // obj 3: data(44 bytes -> 0x4F 0x10 44)
        offs.push_back(static_cast<uint16_t>(b.size()));
        b.push_back(0x4F); b.push_back(0x10); b.push_back(static_cast<uint8_t>(encKey44.size()));
        b.insert(b.end(), encKey44.begin(), encKey44.end());
        // obj 4: int (4 bytes -> 0x12 + be32)
        offs.push_back(static_cast<uint16_t>(b.size()));
        b.push_back(0x12);
        b.push_back((plainSize >> 24) & 0xFF); b.push_back((plainSize >> 16) & 0xFF);
        b.push_back((plainSize >> 8) & 0xFF);  b.push_back(plainSize & 0xFF);

        const uint64_t offTbl = b.size();
        for (uint16_t o : offs) { b.push_back((o >> 8) & 0xFF); b.push_back(o & 0xFF); }
        // 32-byte trailer: 6 zero + offSize(2) + refSize(1) + numObjs(8) + topObj(8) + offTbl(8)
        for (int i = 0; i < 6; ++i) b.push_back(0);
        b.push_back(2); b.push_back(1);
        for (int i = 7; i >= 0; --i) b.push_back((offs.size() >> (i * 8)) & 0xFF);
        for (int i = 0; i < 8; ++i) b.push_back(0);
        for (int i = 7; i >= 0; --i) b.push_back((offTbl >> (i * 8)) & 0xFF);
        return b;
    };

    const fs::path root = bytebackTestTemp("bb_ios_enc_root", "");
    const fs::path backupDir = root / "ENC-IPHONE-01";
    const fs::path dbPath = bytebackTestTemp("bb_ios_enc_scan", ".db");
    const fs::path outDir = bytebackTestTemp("bb_ios_enc_out", "");
    std::error_code ec;
    fs::remove_all(root, ec); fs::remove(dbPath, ec); fs::remove_all(outDir, ec);
    fs::create_directories(backupDir); fs::create_directories(outDir);

    const std::string pwd = "iPhoneBackupPassword!2026";
    const std::vector<uint8_t> dpsl(20, 0x33);
    const std::vector<uint8_t> salt(20, 0x77);
    const uint32_t dpic = 200, iter = 100;

    // Derive passcodeKey using Apple iOS 10.2+ double PBKDF2
    uint8_t step1[32]{}, passcodeKey[32]{};
    ASSERT_EQ(mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA256,
        reinterpret_cast<const unsigned char*>(pwd.data()), pwd.size(),
        dpsl.data(), dpsl.size(), dpic, 32, step1), 0);
    ASSERT_EQ(mbedtls_pkcs5_pbkdf2_hmac_ext(MBEDTLS_MD_SHA1,
        step1, 32, salt.data(), salt.size(), iter, 32, passcodeKey), 0);

    // Class 3 key wrapped with passcodeKey
    uint8_t class3Key[32]{}, wpky[40]{};
    for (int i = 0; i < 32; ++i) class3Key[i] = static_cast<uint8_t>(0xA0 + i);
    size_t wlen = 0;
    ASSERT_TRUE(byteback::crypto::aesKwpWrap(passcodeKey, 32, class3Key, 32, wpky, 40, &wlen));
    ASSERT_EQ(wlen, 40u);

    std::vector<uint8_t> keybag;
    appendTlv(keybag, "VERS", u32beVec(3));
    appendTlv(keybag, "TYPE", u32beVec(2));
    appendTlv(keybag, "SALT", salt);
    appendTlv(keybag, "ITER", u32beVec(iter));
    appendTlv(keybag, "DPSL", dpsl);
    appendTlv(keybag, "DPIC", u32beVec(dpic));
    appendTlv(keybag, "UUID", std::vector<uint8_t>(16, 0x11));
    appendTlv(keybag, "CLAS", u32beVec(3));
    appendTlv(keybag, "WRAP", u32beVec(2));
    appendTlv(keybag, "WPKY", std::vector<uint8_t>(wpky, wpky + 40));

    // ManifestKey & per-file key wrapped with class3Key
    uint8_t manifestAesKey[32]{}, fileAesKey[32]{};
    for (int i = 0; i < 32; ++i) {
        manifestAesKey[i] = static_cast<uint8_t>(0x10 + i);
        fileAesKey[i] = static_cast<uint8_t>(0x50 + i);
    }
    uint8_t wrappedMk[40]{}, wrappedFk[40]{};
    ASSERT_TRUE(byteback::crypto::aesKwpWrap(class3Key, 32, manifestAesKey, 32, wrappedMk, 40, &wlen));
    ASSERT_TRUE(byteback::crypto::aesKwpWrap(class3Key, 32, fileAesKey, 32, wrappedFk, 40, &wlen));

    std::vector<uint8_t> mkBlob = {3, 0, 0, 0};
    mkBlob.insert(mkBlob.end(), wrappedMk, wrappedMk + 40);
    std::vector<uint8_t> fkBlob = {3, 0, 0, 0};
    fkBlob.insert(fkBlob.end(), wrappedFk, wrappedFk + 40);

    // Build valid minimal JPEG payload and encrypt it
    std::vector<uint8_t> jpeg = {0xFF, 0xD8, 0xFF, 0xDB, 0x00, 0x43, 0x00};
    jpeg.insert(jpeg.end(), 64, 16);
    const uint8_t sof0[] = {0xFF, 0xC0, 0x00, 0x0B, 8, 0, 8, 0, 8, 1, 1, 0x11, 0};
    jpeg.insert(jpeg.end(), std::begin(sof0), std::end(sof0));
    const uint8_t dht[] = {0xFF, 0xC4, 0x00, 0x14, 0x00, 1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0, 0};
    jpeg.insert(jpeg.end(), std::begin(dht), std::end(dht));
    const uint8_t sos[] = {0xFF, 0xDA, 0x00, 0x08, 1, 1, 0x00, 0, 63, 0};
    jpeg.insert(jpeg.end(), std::begin(sos), std::end(sos));
    for (int i = 0; i < 2048; ++i) jpeg.push_back(static_cast<uint8_t>(0x21 + (i % 90)));
    jpeg.push_back(0xFF); jpeg.push_back(0xD9);

    const std::string fileId = "cd99999999999999999999999999999999999999";
    writeFileBytes(backupDir / "cd" / fileId, aesCbcEncryptZeroIv(fileAesKey, jpeg));

    // Create plaintext Manifest.db with MBFile bplist blob, then encrypt Manifest.db in place!
    const fs::path plainDb = backupDir / "Manifest.plain.db";
    const auto mbBlob = buildMbFileBplist(fkBlob, jpeg.size());
    sqlite3* mdb = nullptr;
    ASSERT_EQ(sqlite3_open(plainDb.u8string().c_str(), &mdb), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(mdb,
        "CREATE TABLE Files(fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB);",
        nullptr, nullptr, nullptr), SQLITE_OK);
    sqlite3_stmt* ins = nullptr;
    ASSERT_EQ(sqlite3_prepare_v2(mdb,
        "INSERT INTO Files VALUES('cd99999999999999999999999999999999999999','CameraRollDomain','Media/DCIM/IMG_ENC.JPG',1,?);",
        -1, &ins, nullptr), SQLITE_OK);
    sqlite3_bind_blob(ins, 1, mbBlob.data(), static_cast<int>(mbBlob.size()), SQLITE_TRANSIENT);
    ASSERT_EQ(sqlite3_step(ins), SQLITE_DONE);
    sqlite3_finalize(ins);
    sqlite3_close(mdb);

    const auto plainDbBytes = readAllBytes(plainDb);
    fs::remove(plainDb, ec);
    writeFileBytes(backupDir / "Manifest.db", aesCbcEncryptZeroIv(manifestAesKey, plainDbBytes));

    writeTextFile(backupDir / "Manifest.plist",
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<plist version=\"1.0\"><dict>\n"
        "<key>IsEncrypted</key><true/>\n"
        "<key>BackupKeyBag</key><data>" + b64Encode(keybag) + "</data>\n"
        "<key>ManifestKey</key><data>" + b64Encode(mkBlob) + "</data>\n"
        "</dict></plist>\n");

    const std::string srcId = "iosbackup:" + backupDir.u8string();
    EXPECT_EQ(bb_detect_encryption(srcId.c_str()), BB_ENCRYPTION_IOS_BACKUP);

    const std::string dbPathStr = dbPath.u8string();

    // Wrong password MUST fail cleanly
    bb_scan_options badOpts{};
    badOpts.source_id = srcId.c_str();
    badOpts.db_path = dbPathStr.c_str();
    badOpts.unlock_kind = BB_UNLOCK_IOS_BACKUP;
    badOpts.unlock_secret = "wrong-password";
    EXPECT_EQ(bb_scan_create(&badOpts), nullptr);

    // Correct password scans & recovers byte-exact decrypted JPEG!
    bb_scan_options okOpts{};
    okOpts.source_id = srcId.c_str();
    okOpts.db_path = dbPathStr.c_str();
    okOpts.unlock_kind = BB_UNLOCK_IOS_BACKUP;
    okOpts.unlock_secret = pwd.c_str();
    bb_scan_session* s = bb_scan_create(&okOpts);
    ASSERT_NE(s, nullptr) << bb_last_error();

    std::atomic<bool> done{false};
    auto onEv = [](bb_scan_event_kind, const char*, void* u) {
        static_cast<std::atomic<bool>*>(u)->store(true);
    };
    ASSERT_EQ(bb_scan_start(s, nullptr, nullptr, onEv, &done), 0) << bb_last_error();
    for (int i = 0; i < 400 && !done.load(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    ASSERT_TRUE(done.load());

    bb_file_filter flt{};
    flt.status = BB_STATUS_ALL;
    bb_file_entry_ex rows[8]{};
    uint32_t n = 0, gen = 0;
    ASSERT_EQ(bb_query_files_ex(s, &flt, 0, 8, rows, &n, &gen), 0);
    const bb_file_entry_ex* encRow = nullptr;
    for (uint32_t i = 0; i < n; ++i) {
        if (std::strcmp(rows[i].base.name, "IMG_ENC.JPG") == 0) { encRow = &rows[i]; break; }
    }
    ASSERT_NE(encRow, nullptr) << "IMG_ENC.JPG not found in unlocked encrypted iOS backup";
    EXPECT_EQ(encRow->base.size_bytes, jpeg.size());

    struct RecState { std::atomic<bool> fin{false}; std::string path; int ok = 0; } rec;
    auto onRec = [](const bb_recover_result* r, void* u) {
        auto* st = static_cast<RecState*>(u);
        if (r && r->status == BB_RECOVER_OK) { st->path = r->path; ++st->ok; }
        st->fin.store(true);
    };
    const uint64_t fid = encRow->base.file_id;
    ASSERT_EQ(bb_recover_files(s, &fid, 1, outDir.u8string().c_str(), nullptr, onRec, &rec), 0);
    for (int i = 0; i < 400 && !rec.fin.load(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    ASSERT_EQ(rec.ok, 1);
    EXPECT_EQ(readAllBytes(fs::u8path(rec.path)), jpeg);

    bb_scan_destroy(s);
    fs::remove_all(root, ec); fs::remove(dbPath, ec); fs::remove_all(outDir, ec);
}

TEST(MobileNetworkSources, BinaryPlistUtf16TurkishEmojiAndEncryptedManifestDetection) {
    // Helper to encode a bplist00 length-prefixed header (tag hi nibble + count).
    auto appendBplistTagLen = [](std::vector<uint8_t>& b, uint8_t hiNibble, size_t cnt) {
        if (cnt < 15u) {
            b.push_back(static_cast<uint8_t>((hiNibble << 4) | cnt));
        } else if (cnt <= 0xFFu) {
            b.push_back(static_cast<uint8_t>((hiNibble << 4) | 0x0Fu));
            b.push_back(0x10u);
            b.push_back(static_cast<uint8_t>(cnt));
        } else {
            b.push_back(static_cast<uint8_t>((hiNibble << 4) | 0x0Fu));
            b.push_back(0x11u);
            b.push_back(static_cast<uint8_t>((cnt >> 8) & 0xFFu));
            b.push_back(static_cast<uint8_t>(cnt & 0xFFu));
        }
    };
    auto finishBplist = [](std::vector<uint8_t>& b, const std::vector<uint16_t>& offs) {
        const uint64_t offTbl = b.size();
        for (uint16_t o : offs) {
            b.push_back(static_cast<uint8_t>((o >> 8) & 0xFFu));
            b.push_back(static_cast<uint8_t>(o & 0xFFu));
        }
        for (int i = 0; i < 6; ++i) b.push_back(0);
        b.push_back(2u); // offSize
        b.push_back(1u); // refSize
        for (int i = 7; i >= 0; --i) b.push_back(static_cast<uint8_t>((offs.size() >> (i * 8)) & 0xFFu));
        for (int i = 0; i < 8; ++i) b.push_back(0); // topObj = 0
        for (int i = 7; i >= 0; --i) b.push_back(static_cast<uint8_t>((offTbl >> (i * 8)) & 0xFFu));
    };

    // Build binary Manifest.plist with IsEncrypted = boolVal (no XML <true/> anywhere).
    auto buildManifestBplist = [&](bool encryptedVal) -> std::vector<uint8_t> {
        std::vector<uint8_t> b = {'b','p','l','i','s','t','0','0'};
        std::vector<uint16_t> offs;
        // obj 0: dict(1) -> key 1, val 2
        offs.push_back(static_cast<uint16_t>(b.size()));
        b.insert(b.end(), {0xD1u, 1u, 2u});
        // obj 1: ASCII string "IsEncrypted"
        offs.push_back(static_cast<uint16_t>(b.size()));
        const std::string k = "IsEncrypted";
        appendBplistTagLen(b, 5u, k.size());
        b.insert(b.end(), k.begin(), k.end());
        // obj 2: bool true (0x09) or false (0x08)
        offs.push_back(static_cast<uint16_t>(b.size()));
        b.push_back(encryptedVal ? 0x09u : 0x08u);
        finishBplist(b, offs);
        return b;
    };

    // Build binary Info.plist with UTF-16BE Turkish + Emoji Device Name, plus lone-surrogate boundary strings.
    auto buildInfoBplist = [&]() -> std::vector<uint8_t> {
        std::vector<uint8_t> b = {'b','p','l','i','s','t','0','0'};
        std::vector<uint16_t> offs;
        // obj 0: dict(3) -> keys (1, 2, 3), vals (4, 5, 6)
        offs.push_back(static_cast<uint16_t>(b.size()));
        b.insert(b.end(), {0xD3u, 1u, 2u, 3u, 4u, 5u, 6u});

        // obj 1: UTF-16BE key "Device Name" (exercises UTF-16BE dict key parsing too)
        offs.push_back(static_cast<uint16_t>(b.size()));
        const std::string k1 = "Device Name";
        appendBplistTagLen(b, 6u, k1.size());
        for (char c : k1) { b.push_back(0); b.push_back(static_cast<uint8_t>(c)); }

        // obj 2: ASCII key "Product Version"
        offs.push_back(static_cast<uint16_t>(b.size()));
        const std::string k2 = "Product Version";
        appendBplistTagLen(b, 5u, k2.size());
        b.insert(b.end(), k2.begin(), k2.end());

        // obj 3: ASCII key "Serial Number"
        offs.push_back(static_cast<uint16_t>(b.size()));
        const std::string k3 = "Serial Number";
        appendBplistTagLen(b, 5u, k3.size());
        b.insert(b.end(), k3.begin(), k3.end());

        // obj 4: UTF-16BE value: "Çağrı ğüşıöçĞÜŞİÖÇ 📱🔥"
        const std::vector<uint16_t> devNameU16 = {
            0x00C7, 'a', 0x011F, 'r', 0x0131, ' ',
            0x011F, 0x00FC, 0x015F, 0x0131, 0x00F6, 0x00E7,
            0x011E, 0x00DC, 0x015E, 0x0130, 0x00D6, 0x00C7, ' ',
            0xD83D, 0xDCF1, // U+1F4F1 mobile phone emoji
            0xD83D, 0xDD25  // U+1F525 fire emoji
        };
        offs.push_back(static_cast<uint16_t>(b.size()));
        appendBplistTagLen(b, 6u, devNameU16.size());
        for (uint16_t u : devNameU16) {
            b.push_back(static_cast<uint8_t>((u >> 8) & 0xFFu));
            b.push_back(static_cast<uint8_t>(u & 0xFFu));
        }

        // obj 5: UTF-16BE with lone high surrogate followed by '2' -> U+FFFD replacement
        const std::vector<uint16_t> verU16 = {'1', '8', '.', 0xD83D, '2'};
        offs.push_back(static_cast<uint16_t>(b.size()));
        appendBplistTagLen(b, 6u, verU16.size());
        for (uint16_t u : verU16) {
            b.push_back(static_cast<uint8_t>((u >> 8) & 0xFFu));
            b.push_back(static_cast<uint8_t>(u & 0xFFu));
        }

        // obj 6: UTF-16BE with lone low surrogate followed by 'A' -> U+FFFD replacement
        const std::vector<uint16_t> serU16 = {0xDC00, 'A'};
        offs.push_back(static_cast<uint16_t>(b.size()));
        appendBplistTagLen(b, 6u, serU16.size());
        for (uint16_t u : serU16) {
            b.push_back(static_cast<uint8_t>((u >> 8) & 0xFFu));
            b.push_back(static_cast<uint8_t>(u & 0xFFu));
        }

        finishBplist(b, offs);
        return b;
    };

    const fs::path root = bytebackTestTemp("bb_ios_bplist_root", "");
    const fs::path encDir = root / "BPLIST-ENC-01";
    const fs::path plainDir = root / "BPLIST-PLAIN-02";
    const fs::path corruptDir = root / "BPLIST-CORRUPT-03";
    std::error_code ec;
    fs::remove_all(root, ec);
    fs::create_directories(encDir);
    fs::create_directories(plainDir);
    fs::create_directories(corruptDir);

    // Encrypted binary plist backup
    writeFileBytes(encDir / "Info.plist", buildInfoBplist());
    writeFileBytes(encDir / "Manifest.plist", buildManifestBplist(true));
    writeFileBytes(encDir / "Manifest.db", std::vector<uint8_t>(64u, 0xAAu));

    // Unencrypted binary plist backup
    writeFileBytes(plainDir / "Info.plist", buildInfoBplist());
    writeFileBytes(plainDir / "Manifest.plist", buildManifestBplist(false));
    sqlite3* mdb = nullptr;
    ASSERT_EQ(sqlite3_open((plainDir / "Manifest.db").u8string().c_str(), &mdb), SQLITE_OK);
    ASSERT_EQ(sqlite3_exec(mdb,
        "CREATE TABLE Files(fileID TEXT PRIMARY KEY, domain TEXT, relativePath TEXT, flags INTEGER, file BLOB);",
        nullptr, nullptr, nullptr), SQLITE_OK);
    sqlite3_close(mdb);

    // Truncated/corrupt binary plist negative test
    writeFileBytes(corruptDir / "Manifest.plist", {'b','p','l','i','s','t','0','0', 0xFF, 0x00});
    writeFileBytes(corruptDir / "Manifest.db", std::vector<uint8_t>(16u, 0x00u));

    EXPECT_TRUE(byteback::isIosBackupEncrypted(encDir.u8string()));
    EXPECT_FALSE(byteback::isIosBackupEncrypted(plainDir.u8string()));
    EXPECT_FALSE(byteback::isIosBackupEncrypted(corruptDir.u8string()));

    const auto discovered = byteback::discoverIosBackups({root.u8string()});
    ASSERT_EQ(discovered.size(), 3u);

    // Expected UTF-8 bytes for "Çağrı ğüşıöçĞÜŞİÖÇ 📱🔥"
    const std::string wantDeviceName =
        "\xC3\x87" "a\xC4\x9F" "r\xC4\xB1 "
        "\xC4\x9F\xC3\xBC\xC5\x9F\xC4\xB1\xC3\xB6\xC3\xA7"
        "\xC4\x9E\xC3\x9C\xC5\x9E\xC4\xB0\xC3\x96\xC3\x87 "
        "\xF0\x9F\x93\xB1\xF0\x9F\x94\xA5";
    const std::string wantVer = "18.\xEF\xBF\xBD" "2";
    const std::string wantSer = "\xEF\xBF\xBD" "A";

    bool sawEnc = false, sawPlain = false, sawCorrupt = false;
    for (const auto& info : discovered) {
        if (info.backupDir.find("BPLIST-ENC-01") != std::string::npos) {
            sawEnc = true;
            EXPECT_TRUE(info.encrypted);
            EXPECT_EQ(info.deviceName, wantDeviceName);
            EXPECT_EQ(info.iosVersion, wantVer);
            EXPECT_EQ(info.serialNumber, wantSer);
        } else if (info.backupDir.find("BPLIST-PLAIN-02") != std::string::npos) {
            sawPlain = true;
            EXPECT_FALSE(info.encrypted);
            EXPECT_EQ(info.deviceName, wantDeviceName);
        } else if (info.backupDir.find("BPLIST-CORRUPT-03") != std::string::npos) {
            sawCorrupt = true;
            EXPECT_FALSE(info.encrypted);
        }
    }
    EXPECT_TRUE(sawEnc);
    EXPECT_TRUE(sawPlain);
    EXPECT_TRUE(sawCorrupt);

    // Encrypted binary Manifest.plist without password must refuse cleanly.
    std::string err;
    EXPECT_EQ(byteback::assembleIosBackupVolume(encDir.u8string(), err), nullptr);
    EXPECT_NE(err.find("encrypted"), std::string::npos);

    fs::remove_all(root, ec);
}

TEST(MobileNetworkSources, InvalidAdbSerialAndIosUdidRejectedSafely) {
    const std::vector<std::string> badSerials = {
        "",
        "abc; calc.exe",
        "abc & whoami",
        "abc\" shell id \"",
        "-s evil",
        "-d",
        "abc|cat /etc/passwd",
        "abc\nwhoami",
        "../traversal",
        std::string(129u, 'A')
    };
    for (const auto& s : badSerials) {
        EXPECT_TRUE(byteback::probeRootAdbBlockDevices(s).empty()) << "serial=" << s;
    }

    const std::vector<std::string> badUdids = {
        "",
        "1234567",
        std::string(65u, 'A'),
        "00008110; calc",
        "00008110\" backup \"C:\\pwn",
        "--------",
        "GGGGGGGG",
        "00008110-001234567890001E\n"
    };
    const fs::path dummyDest = bytebackTestTemp("bb_bad_udid_dest", "");
    for (const auto& u : badUdids) {
        std::string err;
        EXPECT_FALSE(byteback::triggerIosUsbBackup(u, dummyDest.u8string(), err)) << "udid=" << u;
        EXPECT_FALSE(err.empty()) << "udid=" << u;
    }
}

TEST(MobileNetworkSources, AndroidAbChecksumVerificationAndZeroTempLeakVirtualVolume) {
    auto buildUstarTar = [](const std::string& name, const std::string& body) -> std::vector<uint8_t> {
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
    };
    auto toHex = [](const uint8_t* p, size_t n) -> std::string {
        static const char kHex[] = "0123456789ABCDEF";
        std::string out;
        out.reserve(n * 2u);
        for (size_t i = 0; i < n; ++i) {
            out.push_back(kHex[p[i] >> 4]);
            out.push_back(kHex[p[i] & 0x0Fu]);
        }
        return out;
    };
    auto listTempAbEntries = []() -> std::set<std::string> {
        std::set<std::string> names;
        std::error_code ec;
        const fs::path tmp = fs::temp_directory_path(ec);
        if (ec) return names;
        for (const auto& e : fs::directory_iterator(tmp, ec)) {
            if (ec) break;
            const std::string fn = e.path().filename().u8string();
            if (fn.rfind("byteback_ab_", 0) == 0) names.insert(fn);
        }
        return names;
    };

    const fs::path dir = bytebackTestTemp("bb_ab_sec_test", "");
    const fs::path dbPath = bytebackTestTemp("bb_ab_sec_scan", ".db");
    const fs::path outDir = bytebackTestTemp("bb_ab_sec_recover", "");
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::remove(dbPath, ec);
    fs::remove_all(outDir, ec);
    fs::create_directories(dir);
    fs::create_directories(outDir);

    const std::string payloadText = "ZERO_TEMP_LEAK_ANDROID_AB_CONTENT_2026";
    const auto tar = buildUstarTar("apps/com.byteback.test/f/secret.txt", payloadText);
    uLongf zLen = compressBound(static_cast<uLong>(tar.size()));
    std::vector<uint8_t> ztar(zLen);
    ASSERT_EQ(compress(ztar.data(), &zLen, tar.data(), static_cast<uLong>(tar.size())), Z_OK);
    ztar.resize(zLen);

    const std::string password = "StrongAbPassword#2026";
    const uint8_t userSalt[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
    const uint8_t ckSalt[16] = {16,15,14,13,12,11,10,9,8,7,6,5,4,3,2,1};
    const uint8_t userIv[16] = {0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x01};
    const uint8_t masterIv[16] = {0x21,0x22,0x23,0x24,0x25,0x26,0x27,0x28,0x29,0x2A,0x2B,0x2C,0x2D,0x2E,0x2F,0x30};
    // Mix bytes < 0x80 and >= 0x80 so AOSP v2..v5 signed-char UTF-8 checksum path is exercised.
    const uint8_t masterKey[32] = {
        0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x7F,0x80,0x81,0x90,0xA0,0xB0,0xC0,0xD0,0xFF,
        0x01,0x12,0x23,0x34,0x45,0x56,0x67,0x78,0x89,0x9A,0xAB,0xBC,0xCD,0xDE,0xEF,0xF0
    };
    const uint32_t rounds = 500u;

    auto writeEncryptedAb = [&](const fs::path& abFile, bool useAospUtf8Checksum, bool tamperChecksum) {
        uint8_t userKey[32]{};
        ASSERT_EQ(mbedtls_pkcs5_pbkdf2_hmac_ext(
            MBEDTLS_MD_SHA1, reinterpret_cast<const unsigned char*>(password.data()), password.size(),
            userSalt, sizeof(userSalt), rounds, 32u, userKey), 0);

        uint8_t checksum[32]{};
        if (useAospUtf8Checksum) {
            std::vector<uint8_t> mkUtf8;
            for (uint8_t b : masterKey) {
                if (b < 0x80u) {
                    mkUtf8.push_back(b);
                } else {
                    const uint32_t cp = 0xFF00u | static_cast<uint32_t>(b);
                    mkUtf8.push_back(static_cast<uint8_t>(0xE0u | (cp >> 12)));
                    mkUtf8.push_back(static_cast<uint8_t>(0x80u | ((cp >> 6) & 0x3Fu)));
                    mkUtf8.push_back(static_cast<uint8_t>(0x80u | (cp & 0x3Fu)));
                }
            }
            ASSERT_EQ(mbedtls_pkcs5_pbkdf2_hmac_ext(
                MBEDTLS_MD_SHA1, mkUtf8.data(), mkUtf8.size(),
                ckSalt, sizeof(ckSalt), rounds, 32u, checksum), 0);
        } else {
            ASSERT_EQ(mbedtls_pkcs5_pbkdf2_hmac_ext(
                MBEDTLS_MD_SHA1, masterKey, sizeof(masterKey),
                ckSalt, sizeof(ckSalt), rounds, 32u, checksum), 0);
        }
        if (tamperChecksum) checksum[31] ^= 0x01u;

        std::vector<uint8_t> mkPlain;
        mkPlain.push_back(16u);
        mkPlain.insert(mkPlain.end(), masterIv, masterIv + 16);
        mkPlain.push_back(32u);
        mkPlain.insert(mkPlain.end(), masterKey, masterKey + 32);
        mkPlain.push_back(32u);
        mkPlain.insert(mkPlain.end(), checksum, checksum + 32);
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

        std::ofstream f(abFile, std::ios::binary | std::ios::trunc);
        f << "ANDROID BACKUP\n5\n1\nAES-256\n"
          << toHex(userSalt, sizeof(userSalt)) << "\n"
          << toHex(ckSalt, sizeof(ckSalt)) << "\n"
          << rounds << "\n"
          << toHex(userIv, sizeof(userIv)) << "\n"
          << toHex(mkEnc.data(), mkEnc.size()) << "\n";
        f.write(reinterpret_cast<const char*>(payEnc.data()), static_cast<std::streamsize>(payEnc.size()));
        ASSERT_TRUE(f.good());
    };

    const fs::path validAospUtf8Ab = dir / "valid_utf8_ck.ab";
    const fs::path validRawCkAb = dir / "valid_raw_ck.ab";
    const fs::path tamperedCkAb = dir / "tampered_ck.ab";
    writeEncryptedAb(validAospUtf8Ab, true, false);
    writeEncryptedAb(validRawCkAb, false, false);
    writeEncryptedAb(tamperedCkAb, true, true);

    const auto tempBefore = listTempAbEntries();

    // 1. Wrong password must fail cleanly with ZERO %TEMP% byteback_ab_* leaks.
    std::string err;
    EXPECT_EQ(byteback::assembleAndroidAbVolume(validAospUtf8Ab.u8string(), "wrong-password", err), nullptr);
    EXPECT_FALSE(err.empty());
    EXPECT_EQ(listTempAbEntries(), tempBefore);

    // 2. Right password + valid PKCS#7 padding + valid field lengths, but 1-bit tampered
    //    checksum MUST be rejected by checksum verification with ZERO %TEMP% leaks.
    err.clear();
    EXPECT_EQ(byteback::assembleAndroidAbVolume(tamperedCkAb.u8string(), password, err), nullptr);
    EXPECT_NE(err.find("checksum"), std::string::npos);
    EXPECT_EQ(listTempAbEntries(), tempBefore);

    // 3. Valid AOSP v1 raw-byte 32-byte checksum also mounts in memory with ZERO %TEMP% leaks.
    err.clear();
    auto rawCkVol = byteback::assembleAndroidAbVolume(validRawCkAb.u8string(), password, err);
    ASSERT_NE(rawCkVol, nullptr) << err;
    EXPECT_GT(rawCkVol->capacity(), 0u);
    EXPECT_EQ(listTempAbEntries(), tempBefore);
    rawCkVol.reset();

    // 4. Valid AOSP v2..v5 UTF-8 checksum scans and recovers byte-exact end-to-end with ZERO %TEMP% leaks.
    const std::string srcId = "androidab:" + validAospUtf8Ab.u8string() + "|pass=" + password;
    const std::string dbPathStr = dbPath.u8string();
    bb_scan_options opts{};
    opts.source_id = srcId.c_str();
    opts.db_path = dbPathStr.c_str();
    bb_scan_session* s = bb_scan_create(&opts);
    ASSERT_NE(s, nullptr) << bb_last_error();
    EXPECT_EQ(listTempAbEntries(), tempBefore);

    std::atomic<bool> done{false};
    auto onEv = [](bb_scan_event_kind, const char*, void* u) {
        static_cast<std::atomic<bool>*>(u)->store(true);
    };
    ASSERT_EQ(bb_scan_start(s, nullptr, nullptr, onEv, &done), 0) << bb_last_error();
    for (int i = 0; i < 400 && !done.load(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    ASSERT_TRUE(done.load());

    bb_file_filter flt{};
    flt.status = BB_STATUS_ALL;
    bb_file_entry_ex rows[8]{};
    uint32_t n = 0, gen = 0;
    ASSERT_EQ(bb_query_files_ex(s, &flt, 0, 8, rows, &n, &gen), 0) << bb_last_error();
    const bb_file_entry_ex* secretRow = nullptr;
    for (uint32_t i = 0; i < n; ++i) {
        if (std::strcmp(rows[i].base.name, "secret.txt") == 0) {
            secretRow = &rows[i];
            break;
        }
    }
    ASSERT_NE(secretRow, nullptr) << "secret.txt not found in scanned in-memory .ab volume";
    EXPECT_EQ(secretRow->base.size_bytes, payloadText.size());

    struct RecState { std::atomic<bool> fin{false}; std::string path; int ok = 0; } rec;
    auto onRec = [](const bb_recover_result* r, void* u) {
        auto* st = static_cast<RecState*>(u);
        if (r && r->status == BB_RECOVER_OK) { st->path = r->path; ++st->ok; }
        st->fin.store(true);
    };
    const uint64_t fid = secretRow->base.file_id;
    ASSERT_EQ(bb_recover_files(s, &fid, 1, outDir.u8string().c_str(), nullptr, onRec, &rec), 0) << bb_last_error();
    for (int i = 0; i < 400 && !rec.fin.load(); ++i) std::this_thread::sleep_for(std::chrono::milliseconds(5));
    ASSERT_EQ(rec.ok, 1);
    const auto gotBytes = readAllBytes(fs::u8path(rec.path));
    EXPECT_EQ(std::string(gotBytes.begin(), gotBytes.end()), payloadText);

    bb_scan_destroy(s);
    EXPECT_EQ(listTempAbEntries(), tempBefore);

    fs::remove_all(dir, ec);
    fs::remove(dbPath, ec);
    fs::remove_all(outDir, ec);
}

TEST(MobileNetworkSources, LogicalIsoVolumeLruCacheReadsManyFilesAndReleasesHandles) {
    const fs::path dir = bytebackTestTemp("bb_lru_iso_test", "");
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir);

    constexpr size_t kNumFiles = 64u; // > 32 LRU cache capacity
    std::vector<byteback::LogicalFileEntry> entries;
    std::map<std::string, std::vector<uint8_t>> expectedByName;

    for (size_t i = 0; i < kNumFiles; ++i) {
        char nameBuf[32]{};
        std::snprintf(nameBuf, sizeof(nameBuf), "file_%02u.bin", static_cast<unsigned>(i));
        const std::string fname(nameBuf);
        const size_t sz = 4096u + i * 37u;
        std::vector<uint8_t> data(sz);
        for (size_t b = 0; b < sz; ++b) {
            data[b] = static_cast<uint8_t>((i * 29u + b * 7u + 0xA5u) & 0xFFu);
        }
        const fs::path hostPath = dir / fname;
        writeFileBytes(hostPath, data);

        byteback::LogicalFileEntry e;
        e.virtualPath = "Data/" + fname;
        e.hostPath = hostPath.u8string();
        e.sizeBytes = sz;
        e.modifiedAt = 1700000000 + static_cast<int64_t>(i);
        entries.push_back(std::move(e));
        expectedByName[fname] = std::move(data);
    }

    std::string err;
    auto vol = byteback::buildLogicalIsoVolume("LRU_TEST", "lru:test", std::move(entries), err);
    ASSERT_NE(vol, nullptr) << err;

    struct ParsedLoc {
        uint64_t byteOffset = 0;
        uint64_t sizeBytes = 0;
    };
    std::map<std::string, ParsedLoc> parsed;
    {
        byteback::DiskReader reader;
        reader.setRaidBackend(vol);
        byteback::Iso9660Parser parser;
        ASSERT_TRUE(parser.scan(reader, [&](const byteback::FileRecord& fr) {
            if (fr.source == "iso9660" && expectedByName.count(fr.name)) {
                parsed[fr.name] = ParsedLoc{
                    fr.startSector * static_cast<uint64_t>(reader.getSectorSize()) + fr.startByteOffset,
                    fr.sizeBytes
                };
            }
        }));
    }
    ASSERT_EQ(parsed.size(), kNumFiles);

    // Pass 1: read tail of every file (0..63) to trigger EOF + >32 LRU evictions.
    for (size_t i = 0; i < kNumFiles; ++i) {
        char nameBuf[32]{};
        std::snprintf(nameBuf, sizeof(nameBuf), "file_%02u.bin", static_cast<unsigned>(i));
        const auto& exp = expectedByName.at(nameBuf);
        const auto& loc = parsed.at(nameBuf);
        ASSERT_EQ(loc.sizeBytes, exp.size());
        const size_t tailLen = 256u;
        const size_t tailOff = exp.size() - tailLen;
        const auto got = vol->read(static_cast<size_t>(loc.byteOffset + tailOff), tailLen);
        ASSERT_EQ(got.size(), tailLen);
        EXPECT_EQ(std::memcmp(got.data(), exp.data() + tailOff, tailLen), 0) << "tail mismatch file=" << nameBuf;
    }

    // Pass 2: reverse-order head reads (63..0) testing re-seek after EOF & re-open after eviction.
    for (size_t rev = 0; rev < kNumFiles; ++rev) {
        const size_t i = kNumFiles - 1u - rev;
        char nameBuf[32]{};
        std::snprintf(nameBuf, sizeof(nameBuf), "file_%02u.bin", static_cast<unsigned>(i));
        const auto& exp = expectedByName.at(nameBuf);
        const auto& loc = parsed.at(nameBuf);
        const auto got = vol->read(static_cast<size_t>(loc.byteOffset), 512u);
        ASSERT_EQ(got.size(), 512u);
        EXPECT_EQ(std::memcmp(got.data(), exp.data(), 512u), 0) << "head mismatch file=" << nameBuf;
    }

    // Pass 3: interleaved full-file reads (0, 63, 1, 62, ...) + concurrent multithreaded reads.
    std::atomic<bool> threadMismatch{false};
    std::vector<std::thread> workers;
    for (int t = 0; t < 4; ++t) {
        workers.emplace_back([&, t]() {
            for (size_t step = 0; step < kNumFiles; ++step) {
                const size_t idx = (t % 2 == 0)
                    ? ((step * 7u + static_cast<size_t>(t) * 13u) % kNumFiles)
                    : (kNumFiles - 1u - ((step * 5u + static_cast<size_t>(t) * 11u) % kNumFiles));
                char nameBuf[32]{};
                std::snprintf(nameBuf, sizeof(nameBuf), "file_%02u.bin", static_cast<unsigned>(idx));
                const auto& exp = expectedByName.at(nameBuf);
                const auto& loc = parsed.at(nameBuf);
                const auto got = vol->read(static_cast<size_t>(loc.byteOffset), exp.size());
                if (got != exp) {
                    threadMismatch.store(true);
                }
            }
        });
    }
    for (auto& w : workers) w.join();
    EXPECT_FALSE(threadMismatch.load());

    // Destroy volume and immediately delete host directory — fails on Windows if any handle leaked.
    vol.reset();
    std::error_code rmEc;
    fs::remove_all(dir, rmEc);
    EXPECT_FALSE(rmEc) << "remove_all failed (leaked file handle?): " << rmEc.message();
    EXPECT_FALSE(fs::exists(dir));
}

TEST(MobileNetworkSources, LogicalIsoVolumeMultiExtentMetadataExceeds4GiB) {
    constexpr uint64_t kFiveGiB = 5ull * 1024ull * 1024ull * 1024ull;
    constexpr uint32_t kMaxIsoExtent = 0xFFFFF800u;
    constexpr uint32_t kIsoSec = 2048u;

    std::vector<byteback::LogicalFileEntry> entries;
    byteback::LogicalFileEntry huge;
    huge.virtualPath = "Videos/huge_5gib.mov";
    huge.hostPath = "";
    huge.sizeBytes = kFiveGiB;
    huge.modifiedAt = 1700000000;
    entries.push_back(std::move(huge));

    std::string err;
    auto vol = byteback::buildLogicalIsoVolume("HUGE_VOL", "huge:5gib", std::move(entries), err);
    ASSERT_NE(vol, nullptr) << err;
    EXPECT_GT(vol->capacity(), kFiveGiB);

    auto rdLe32 = [](const uint8_t* p) -> uint32_t {
        return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
    };
    auto decodeJolietName = [](const uint8_t* id, uint8_t idLen) -> std::string {
        if (idLen < 2u || (idLen % 2u) != 0) return {};
        std::string s;
        for (size_t i = 0; i < idLen; i += 2) {
            const uint16_t u = static_cast<uint16_t>((static_cast<uint16_t>(id[i]) << 8) | id[i + 1]);
            s.push_back(u < 0x80u ? static_cast<char>(u) : '?');
        }
        return s;
    };

    // Inspect Joliet SVD at sector 17 (metadata only, never reading payload).
    const auto svd = vol->read(17u * kIsoSec, kIsoSec);
    ASSERT_EQ(svd.size(), kIsoSec);
    ASSERT_EQ(svd[0], 2u);
    ASSERT_EQ(std::memcmp(svd.data() + 1, "CD001", 5), 0);
    ASSERT_EQ(svd[88], 0x25u);
    ASSERT_EQ(svd[89], 0x2Fu);
    ASSERT_EQ(svd[90], 0x45u);

    const uint32_t rootLba = rdLe32(svd.data() + 156 + 2);
    const uint32_t rootLen = rdLe32(svd.data() + 156 + 10);
    ASSERT_GT(rootLba, 18u);
    ASSERT_GE(rootLen, kIsoSec);

    const auto rootDir = vol->read(static_cast<size_t>(rootLba) * kIsoSec, rootLen);
    ASSERT_EQ(rootDir.size(), rootLen);

    uint32_t videosLba = 0;
    uint32_t videosLen = 0;
    for (size_t pos = 0; pos < rootDir.size(); ) {
        const uint8_t recLen = rootDir[pos];
        if (recLen == 0) {
            pos = ((pos / kIsoSec) + 1u) * kIsoSec;
            continue;
        }
        ASSERT_GE(recLen, 34u);
        const uint8_t flags = rootDir[pos + 25];
        const uint8_t idLen = rootDir[pos + 32];
        const std::string name = decodeJolietName(rootDir.data() + pos + 33, idLen);
        if ((flags & 0x02u) != 0 && name == "Videos") {
            videosLba = rdLe32(rootDir.data() + pos + 2);
            videosLen = rdLe32(rootDir.data() + pos + 10);
            break;
        }
        pos += recLen;
    }
    ASSERT_GT(videosLba, 18u);
    ASSERT_GE(videosLen, kIsoSec);

    const auto videosDir = vol->read(static_cast<size_t>(videosLba) * kIsoSec, videosLen);
    ASSERT_EQ(videosDir.size(), videosLen);

    struct RawExtRec {
        uint32_t lba = 0;
        uint32_t len = 0;
        uint8_t flags = 0;
    };
    std::vector<RawExtRec> fileRecs;
    for (size_t pos = 0; pos < videosDir.size(); ) {
        const uint8_t recLen = videosDir[pos];
        if (recLen == 0) {
            pos = ((pos / kIsoSec) + 1u) * kIsoSec;
            continue;
        }
        ASSERT_GE(recLen, 34u);
        const uint8_t flags = videosDir[pos + 25];
        const uint8_t idLen = videosDir[pos + 32];
        const std::string name = decodeJolietName(videosDir.data() + pos + 33, idLen);
        if (name == "huge_5gib.mov") {
            RawExtRec r;
            r.lba = rdLe32(videosDir.data() + pos + 2);
            r.len = rdLe32(videosDir.data() + pos + 10);
            r.flags = flags;
            fileRecs.push_back(r);
        }
        pos += recLen;
    }

    // ECMA-119 §6.5.1: 5 GiB splits into 2 consecutive extents; extent 0 has flag 0x80.
    ASSERT_EQ(fileRecs.size(), 2u);
    EXPECT_EQ(fileRecs[0].flags, 0x80u);
    EXPECT_EQ(fileRecs[0].len, kMaxIsoExtent);
    EXPECT_EQ(fileRecs[1].flags, 0x00u);
    EXPECT_EQ(static_cast<uint64_t>(fileRecs[0].len) + static_cast<uint64_t>(fileRecs[1].len), kFiveGiB);
    EXPECT_EQ(fileRecs[1].lba, fileRecs[0].lba + (kMaxIsoExtent / kIsoSec));

    // Verify Iso9660Parser stitches the 2 extents back into a single 5 GiB FileRecord.
    byteback::DiskReader reader;
    reader.setRaidBackend(vol);
    byteback::Iso9660Parser parser;
    bool foundHuge = false;
    uint64_t parsedSize = 0;
    size_t parsedRunCount = 0;
    ASSERT_TRUE(parser.scan(reader, [&](const byteback::FileRecord& fr) {
        if (fr.source == "iso9660" && fr.name == "huge_5gib.mov") {
            foundHuge = true;
            parsedSize = fr.sizeBytes;
            parsedRunCount = fr.runs.size();
        }
    }));
    EXPECT_TRUE(foundHuge);
    EXPECT_EQ(parsedSize, kFiveGiB);
    EXPECT_EQ(parsedRunCount, 2u);
}

TEST(MobileNetworkSources, AndroidMtpUriRejectsNonexistentDeviceWithActionableError) {
    std::string err1;
    auto v1 = byteback::assembleAndroidSourceVolume("mtp:nonexistent_device_id", err1);
    EXPECT_EQ(v1, nullptr);
    EXPECT_FALSE(err1.empty());
    EXPECT_NE(err1.find("MTP"), std::string::npos) << err1;
    EXPECT_EQ(err1.find("pull or export"), std::string::npos) << err1;

    std::string err2;
    auto v2 = byteback::assembleAndroidSourceVolume("android-mtp:nonexistent_device_id", err2);
    EXPECT_EQ(v2, nullptr);
    EXPECT_FALSE(err2.empty());
    EXPECT_NE(err2.find("MTP"), std::string::npos) << err2;
    EXPECT_EQ(err2.find("pull or export"), std::string::npos) << err2;

    std::string err3;
    auto v3 = byteback::assembleAndroidSourceVolume("mtp:", err3);
    EXPECT_EQ(v3, nullptr);
    EXPECT_NE(err3.find("MTP"), std::string::npos) << err3;

    std::string err4;
    auto v4 = byteback::assembleAndroidSourceVolume("adb:FAKE_SERIAL_01", err4);
    EXPECT_EQ(v4, nullptr);
    EXPECT_NE(err4.find("ADB"), std::string::npos) << err4;
}

TEST(MobileNetworkSources, NetworkDiscoveryOnlyEmitsImageFilesNotBareDirectories) {
    // Pure extension filter positive & negative checks.
    EXPECT_TRUE(byteback::isScannableNetworkImageExtension("disk.dd"));
    EXPECT_TRUE(byteback::isScannableNetworkImageExtension("disk.RAW"));
    EXPECT_TRUE(byteback::isScannableNetworkImageExtension("disk.img"));
    EXPECT_TRUE(byteback::isScannableNetworkImageExtension("case.E01"));
    EXPECT_TRUE(byteback::isScannableNetworkImageExtension("case.ex01"));
    EXPECT_TRUE(byteback::isScannableNetworkImageExtension("case.aff4"));
    EXPECT_TRUE(byteback::isScannableNetworkImageExtension("vm.vhd"));
    EXPECT_TRUE(byteback::isScannableNetworkImageExtension("vm.VhDx"));
    EXPECT_TRUE(byteback::isScannableNetworkImageExtension("vm.vmdk"));
    EXPECT_TRUE(byteback::isScannableNetworkImageExtension("vm.vdi"));
    EXPECT_TRUE(byteback::isScannableNetworkImageExtension("vm.qcow2"));
    EXPECT_TRUE(byteback::isScannableNetworkImageExtension("mac.dmg"));
    EXPECT_TRUE(byteback::isScannableNetworkImageExtension("disc.iso"));
    EXPECT_FALSE(byteback::isScannableNetworkImageExtension(""));
    EXPECT_FALSE(byteback::isScannableNetworkImageExtension(".dd"));
    EXPECT_FALSE(byteback::isScannableNetworkImageExtension("readme.txt"));
    EXPECT_FALSE(byteback::isScannableNetworkImageExtension("archive.zip"));
    EXPECT_FALSE(byteback::isScannableNetworkImageExtension("dir.dd/readme"));
    EXPECT_FALSE(byteback::isScannableNetworkImageExtension("disk.dd.bak"));

    const fs::path dir = bytebackTestTemp("bb_net_smb_filter", "");
    std::error_code ec;
    fs::remove_all(dir, ec);
    fs::create_directories(dir / "sub_folder");
    fs::create_directories(dir / "fake_dir.dd"); // directory with image-like suffix must be ignored

    writeTextFile(dir / "readme.txt", "not a disk image");
    writeTextFile(dir / "notes.json", "{\"ok\":true}");
    writeFileBytes(dir / "sub_folder" / "nested.dd", std::vector<uint8_t>(1024u, 0xCCu)); // nested: non-recursive must skip
    writeFileBytes(dir / "disk01.dd", std::vector<uint8_t>(4096u, 0x11u));
    writeFileBytes(dir / "evidence.E01", std::vector<uint8_t>(2048u, 0x22u));
    writeFileBytes(dir / "vm_disk.VhDx", std::vector<uint8_t>(8192u, 0x33u));

    const auto found = byteback::discoverNetworkImagesInDirectory(dir.u8string(), "SMB (Z:)");
    ASSERT_EQ(found.size(), 3u);

    std::map<std::string, byteback::NetworkSourceInfo> byName;
    for (const auto& info : found) {
        EXPECT_EQ(info.protocol, "SMB");
        EXPECT_EQ(info.displayName.rfind("SMB (Z:) ", 0), 0u) << info.displayName;
        EXPECT_NE(info.id, dir.u8string());
        const std::string fname = fs::u8path(info.id).filename().u8string();
        byName[fname] = info;
    }

    ASSERT_EQ(byName.count("disk01.dd"), 1u);
    EXPECT_EQ(byName["disk01.dd"].sizeBytes, 4096u);
    EXPECT_EQ(byName["disk01.dd"].displayName, "SMB (Z:) disk01.dd");

    ASSERT_EQ(byName.count("evidence.E01"), 1u);
    EXPECT_EQ(byName["evidence.E01"].sizeBytes, 2048u);
    EXPECT_EQ(byName["evidence.E01"].displayName, "SMB (Z:) evidence.E01");

    ASSERT_EQ(byName.count("vm_disk.VhDx"), 1u);
    EXPECT_EQ(byName["vm_disk.VhDx"].sizeBytes, 8192u);
    EXPECT_EQ(byName["vm_disk.VhDx"].displayName, "SMB (Z:) vm_disk.VhDx");

    EXPECT_EQ(byName.count("readme.txt"), 0u);
    EXPECT_EQ(byName.count("notes.json"), 0u);
    EXPECT_EQ(byName.count("sub_folder"), 0u);
    EXPECT_EQ(byName.count("fake_dir.dd"), 0u);
    EXPECT_EQ(byName.count("nested.dd"), 0u);

    // Nonexistent directory returns empty list without throwing.
    EXPECT_TRUE(byteback::discoverNetworkImagesInDirectory((dir / "does_not_exist").u8string(), "SMB (Z:)").empty());

    fs::remove_all(dir, ec);
}
