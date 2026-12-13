#include <gtest/gtest.h>
#include "fs/apfs_crypto.h"
#include "fs/apfs_container.h"
#include "crypto/byteback_aes.h"
#include "crypto/byteback_aes_kwp.h"
#include "crypto/byteback_sha256.h"
#include "byteback_fs.h"
#include "byteback_io.h"
#include "byteback_recovery.h"
#include "recovery/preview_reader.h"
#include "test_temp_path.h"
#include "apfs_fv2_fixture.h"

#include <atomic>
#include <cstring>
#include <fstream>
#include <filesystem>
#include <iterator>
#include <vector>

using namespace byteback;
using namespace apfsfv2;

namespace {

struct FixtureIds {
    uint8_t containerUuid[16];
    uint8_t volumeUuid[16];
    uint8_t userUuid[16];
    FixtureIds() {
        for (int i = 0; i < 16; ++i) {
            containerUuid[i] = static_cast<uint8_t>(0xC0 + i);
            volumeUuid[i] = static_cast<uint8_t>(0xA0 + i);
            userUuid[i] = static_cast<uint8_t>(0x90 + i);
        }
    }
};

} // namespace

TEST(ApfsCrypto, ParseKeybagEntries) {
    FixtureIds ids;
    std::vector<uint8_t> payload(32, 0xAB);
    auto blk = buildKeybag('s', {{apfs::kKbTagVolumeKey, {ids.volumeUuid, payload}}});
    std::vector<apfs::KeybagEntry> entries;
    ASSERT_TRUE(apfs::parseKeybag(blk.data(), blk.size(), entries));
    ASSERT_EQ(entries.size(), 1u);
    EXPECT_EQ(entries[0].tag, apfs::kKbTagVolumeKey);
    EXPECT_EQ(entries[0].data, payload);
    EXPECT_EQ(std::memcmp(entries[0].uuid, ids.volumeUuid, 16), 0);
}

TEST(ApfsCrypto, ParseKeybagRejectsNonKeybag) {
    std::vector<uint8_t> junk(4096, 0xEE);
    std::vector<apfs::KeybagEntry> entries;
    EXPECT_FALSE(apfs::parseKeybag(junk.data(), junk.size(), entries));
}

TEST(ApfsCrypto, KeybagXtsRoundtrip) {
    FixtureIds ids;
    std::vector<uint8_t> payload(32, 0x5A);
    auto blk = buildKeybag('s', {{apfs::kKbTagVolumeKey, {ids.volumeUuid, payload}}});
    std::vector<uint8_t> plain = blk;

    apfs::encryptKeybagBlocks(blk.data(), blk.size(), 100, 4096, ids.containerUuid);
    EXPECT_NE(std::memcmp(blk.data(), plain.data(), 512), 0) << "ciphertext must differ";

    apfs::decryptKeybagBlocks(blk.data(), blk.size(), 100, 4096, ids.containerUuid);
    EXPECT_EQ(std::memcmp(blk.data(), plain.data(), blk.size()), 0) << "decrypt must restore";

    // entries must parse after decryption
    std::vector<apfs::KeybagEntry> entries;
    ASSERT_TRUE(apfs::parseKeybag(blk.data(), blk.size(), entries));
    ASSERT_EQ(entries.size(), 1u);
}

TEST(ApfsCrypto, KekBlobDerRoundtrip) {
    apfs::KekBlob in;
    for (int i = 0; i < 16; ++i) {
        in.uuid[i] = static_cast<uint8_t>(0xA0 + i);
        in.salt[i] = static_cast<uint8_t>(0x55 + i);
    }
    in.flags = 0;
    in.iterations = 42424;
    in.wrappedKek.assign(40, 0x77);
    auto der = apfs::encodeKekBlob(in);

    apfs::KekBlob out;
    ASSERT_TRUE(apfs::decodeKekBlob(der.data(), der.size(), out));
    EXPECT_EQ(out.iterations, in.iterations);
    EXPECT_EQ(out.wrappedKek, in.wrappedKek);
    EXPECT_EQ(std::memcmp(out.salt, in.salt, 16), 0);
    EXPECT_EQ(std::memcmp(out.uuid, in.uuid, 16), 0);
}

TEST(ApfsCrypto, UnlockChainEndToEnd) {
    // Real crypto chain: choose VEK+KEK, wrap KEK with PBKDF2(password),
    // wrap VEK with KEK — then run the unlock path backwards.
    const std::string password = "correct horse battery staple";
    uint8_t vek[32], kek[32];
    for (int i = 0; i < 32; ++i) {
        vek[i] = static_cast<uint8_t>(i * 3 + 1);
        kek[i] = static_cast<uint8_t>(i * 5 + 2);
    }

    // build KEK blob: wrapped with the PBKDF2-derived key
    apfs::KekBlob kekBlob;
    for (int i = 0; i < 16; ++i) kekBlob.salt[i] = static_cast<uint8_t>(0x30 + i);
    kekBlob.iterations = 1000;
    kekBlob.flags = 0; // AES-256
    uint8_t dk[32];
    crypto::pbkdf2HmacSha256(reinterpret_cast<const uint8_t*>(password.data()), password.size(),
                             kekBlob.salt, 16, 1000, dk, 32);
    kekBlob.wrappedKek.resize(64);
    size_t wrappedLen = 0;
    ASSERT_TRUE(crypto::aesKwpWrap(dk, 32, kek, 32, kekBlob.wrappedKek.data(), 64, &wrappedLen));
    kekBlob.wrappedKek.resize(wrappedLen);

    // build VEK blob: wrapped with the KEK
    apfs::VekBlob vekBlob;
    vekBlob.flags = 0;
    vekBlob.wrappedVek.resize(64);
    ASSERT_TRUE(crypto::aesKwpWrap(kek, 32, vek, 32, vekBlob.wrappedVek.data(), 64, &wrappedLen));
    vekBlob.wrappedVek.resize(wrappedLen);

    // DER roundtrip through the on-disk encoding
    auto kekDer = apfs::encodeKekBlob(kekBlob);
    auto vekDer = apfs::encodeVekBlob(vekBlob);
    apfs::KekBlob kekParsed;
    apfs::VekBlob vekParsed;
    ASSERT_TRUE(apfs::decodeKekBlob(kekDer.data(), kekDer.size(), kekParsed));
    ASSERT_TRUE(apfs::decodeVekBlob(vekDer.data(), vekDer.size(), vekParsed));

    // unlock: password -> KEK
    uint8_t kekOut[32];
    size_t kekLen = 0;
    ASSERT_TRUE(apfs::unwrapKekWithPassword(password, kekParsed, kekOut, kekLen));
    ASSERT_EQ(kekLen, 32u);
    EXPECT_EQ(std::memcmp(kekOut, kek, 32), 0);

    // wrong password must fail the RFC3394 integrity check
    uint8_t junkOut[32];
    size_t junkLen = 0;
    EXPECT_FALSE(apfs::unwrapKekWithPassword("wrong password", kekParsed, junkOut, junkLen));

    // unlock: KEK -> VEK
    uint8_t vekOut[32];
    ASSERT_TRUE(apfs::unwrapVek(vekParsed, kekOut, kekLen, vekOut));
    EXPECT_EQ(std::memcmp(vekOut, vek, 32), 0);
}

TEST(ApfsCrypto, CoreStorageVekExtendsViaSha256) {
    // 128-bit CoreStorage VEK: unwrap 16 bytes, extend with SHA256(vek||uuid)[0:16]
    uint8_t kek[16];
    uint8_t vek16[16];
    for (int i = 0; i < 16; ++i) {
        kek[i] = static_cast<uint8_t>(i + 11);
        vek16[i] = static_cast<uint8_t>(i * 7 + 3);
    }
    apfs::VekBlob blob;
    blob.flags = 0x2; // corestorage
    for (int i = 0; i < 16; ++i) blob.uuid[i] = static_cast<uint8_t>(0xA0 + i);
    blob.wrappedVek.resize(64);
    size_t wrappedLen = 0;
    ASSERT_TRUE(crypto::aesKwpWrap(kek, 16, vek16, 16, blob.wrappedVek.data(), 64, &wrappedLen));
    blob.wrappedVek.resize(wrappedLen);

    uint8_t vekOut[32];
    ASSERT_TRUE(apfs::unwrapVek(blob, kek, 16, vekOut));
    EXPECT_EQ(std::memcmp(vekOut, vek16, 16), 0);

    uint8_t buf[32];
    std::memcpy(buf, vek16, 16);
    std::memcpy(buf + 16, blob.uuid, 16);
    uint8_t hash[32];
    crypto::sha256(buf, sizeof(buf), hash);
    EXPECT_EQ(std::memcmp(vekOut + 16, hash, 16), 0) << "upper half is the extension hash";
}

TEST(ApfsCrypto, UnlockOrchestrationFindsVek) {
    EncContainer c = buildEncryptedContainer();
    DiskReader reader;
    reader.attachMemoryVolume(c.img);

    uint8_t vekOut[32];
    ASSERT_TRUE(unlockApfsVolumeWithPassword(reader, 0, kBlk, c.containerUuid, c.volumeUuid,
                                             c.password.c_str(), vekOut));
    EXPECT_EQ(std::memcmp(vekOut, c.vek, 32), 0);

    uint8_t junk[32];
    EXPECT_FALSE(unlockApfsVolumeWithPassword(reader, 0, kBlk, c.containerUuid, c.volumeUuid,
                                              "wrong-password", junk));
}

TEST(ApfsCrypto, ProbeDetectsOnekeyVolume) {
    EncContainer c = buildEncryptedContainer();
    DiskReader reader;
    reader.attachMemoryVolume(c.img);
    bool enc = false;
    uint8_t uuid[16];
    ASSERT_TRUE(probeApfsVolumeEncryption(reader, kBlk, enc, uuid));
    EXPECT_TRUE(enc);
    EXPECT_EQ(std::memcmp(uuid, c.volumeUuid, 16), 0);
}

TEST(ApfsCrypto, ScanDecryptsCatalogAndFindsFile) {
    EncContainer c = buildEncryptedContainer();
    DiskReader reader;
    reader.attachMemoryVolume(c.img);
    ASSERT_TRUE(reader.setApfsVek(c.vek));

    std::vector<FileRecord> recs;
    std::atomic<bool> running{true};
    walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) { recs.push_back(fr); }, &running);

    const FileRecord* hello = findName(recs, "hello.txt");
    ASSERT_NE(hello, nullptr) << "decrypted catalog must yield hello.txt";
    EXPECT_EQ(hello->sizeBytes, static_cast<uint64_t>(kBlk));
    ASSERT_FALSE(hello->runs.empty());
    EXPECT_EQ(hello->runs[0].apfsCryptoId, c.cryptoId) << "extent crypto_id must reach the run";
}

TEST(ApfsCrypto, LockedVolumeEmitsHintNotFiles) {
    EncContainer c = buildEncryptedContainer();
    DiskReader reader;
    reader.attachMemoryVolume(c.img);
    // no VEK installed — the volume must surface as a locked hint
    std::vector<FileRecord> recs;
    std::atomic<bool> running{true};
    walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) { recs.push_back(fr); }, &running);
    EXPECT_EQ(findName(recs, "hello.txt"), nullptr);
    bool sawLocked = false;
    for (const auto& r : recs) {
        if (r.source == "apfs_filevault_locked") sawLocked = true;
    }
    EXPECT_TRUE(sawLocked) << "locked volume must emit the unlock hint";
}

TEST(ApfsCrypto, RecoveryDecryptsExtentByteExact) {
    EncContainer c = buildEncryptedContainer();
    DiskReader reader;
    reader.attachMemoryVolume(c.img);
    ASSERT_TRUE(reader.setApfsVek(c.vek));

    std::vector<FileRecord> recs;
    std::atomic<bool> running{true};
    walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) { recs.push_back(fr); }, &running);
    const FileRecord* hello = findName(recs, "hello.txt");
    ASSERT_NE(hello, nullptr);
    ASSERT_FALSE(hello->runs.empty());
    EXPECT_EQ(hello->runs[0].apfsCryptoId, c.cryptoId);

    RecoveryEngine engine;
    const auto dir = bytebackTestTemp("bb_apfs_fv2");
    std::filesystem::remove_all(dir);
    std::filesystem::create_directories(dir);
    auto res = engine.recoverFile(reader, *hello, dir.u8string());
    ASSERT_TRUE(res.success) << res.error;
    std::string got;
    {
        std::ifstream in(res.destPath, std::ios::binary);
        got.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
    }
    ASSERT_EQ(got.size(), c.plaintext.size());
    EXPECT_TRUE(std::equal(got.begin(), got.end(),
                           reinterpret_cast<const char*>(c.plaintext.data())))
        << "decrypted payload must match the plaintext byte for byte";
}

TEST(ApfsCrypto, PreviewPrefixDecryptsWithVek) {
    EncContainer c = buildEncryptedContainer();
    DiskReader reader;
    reader.attachMemoryVolume(c.img);
    ASSERT_TRUE(reader.setApfsVek(c.vek));

    std::vector<FileRecord> recs;
    std::atomic<bool> running{true};
    walkApfsContainer(reader, 0, 0, [&](const FileRecord& fr) { recs.push_back(fr); }, &running);
    const FileRecord* hello = findName(recs, "hello.txt");
    ASSERT_NE(hello, nullptr);

    std::vector<uint8_t> prefix;
    ASSERT_TRUE(readRecordPrefix(reader, *hello, prefix, 64 * 1024));
    ASSERT_GE(prefix.size(), c.plaintext.size());
    EXPECT_TRUE(std::equal(c.plaintext.begin(), c.plaintext.end(), prefix.begin()))
        << "preview bytes must be decrypted plaintext";
}

TEST(ApfsCrypto, PreviewPrefixWithoutVekStaysCiphertext) {
    EncContainer c = buildEncryptedContainer();
    DiskReader reader;
    reader.attachMemoryVolume(c.img);
    // No walk possible without the VEK (btree is ciphertext), so build the
    // record the scan would have produced and read through a keyless reader.
    FileRecord rec;
    rec.name = "hello.txt";
    rec.sizeBytes = c.plaintext.size();
    FileRecord::DataRun run;
    run.startSector = (10ull * kBlk) / 512;
    run.sectorCount = kBlk / 512;
    run.apfsCryptoId = c.cryptoId;
    rec.runs.push_back(run);

    std::vector<uint8_t> prefix;
    ASSERT_TRUE(readRecordPrefix(reader, rec, prefix, 64 * 1024));
    ASSERT_GE(prefix.size(), 16u);
    EXPECT_FALSE(std::equal(c.plaintext.begin(), c.plaintext.begin() + 16, prefix.begin()))
        << "a keyless reader must not invent plaintext";
}
