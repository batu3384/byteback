#include "byteback_api.h"
#include "fs/ios_backup.h"
#include "fs/android_source.h"
#include "io/network_source.h"
#include "test_temp_path.h"
#include "../../third_party/sqlite3.h"

#include <gtest/gtest.h>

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
