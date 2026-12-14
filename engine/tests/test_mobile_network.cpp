#include "byteback_api.h"
#include "crypto/byteback_aes_kwp.h"
#include "fs/ios_backup.h"
#include "fs/android_source.h"
#include "io/network_source.h"
#include "test_temp_path.h"
#include "../../third_party/sqlite3.h"

#include <gtest/gtest.h>
#include <mbedtls/aes.h>
#include <mbedtls/pkcs5.h>

#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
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
    bb_scan_options opts{};
    opts.source_id = found[0].id.c_str();
    opts.db_path = dbPath.u8string().c_str();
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
    bb_scan_options opts{};
    opts.source_id = srcId.c_str();
    opts.db_path = dbPath.u8string().c_str();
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

    // Wrong password MUST fail cleanly
    bb_scan_options badOpts{};
    badOpts.source_id = srcId.c_str();
    badOpts.db_path = dbPath.u8string().c_str();
    badOpts.unlock_kind = BB_UNLOCK_IOS_BACKUP;
    badOpts.unlock_secret = "wrong-password";
    EXPECT_EQ(bb_scan_create(&badOpts), nullptr);

    // Correct password scans & recovers byte-exact decrypted JPEG!
    bb_scan_options okOpts{};
    okOpts.source_id = srcId.c_str();
    okOpts.db_path = dbPath.u8string().c_str();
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
