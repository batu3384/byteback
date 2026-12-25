#pragma once

#include "byteback_carver.h"
#include "byteback_fs.h"
#include "byteback_io.h"
#include "carver/avc_utils.h"
#include "carver/embedded_metadata.h"
#include "carver/file_validators.h"
#include "carver/structural_parsers.h"
#include "carver/video_reconstructor.h"
#include "crypto/ecryptfs.h"
#include "crypto/wd_bridge.h"
#include "forensic/hex_templates.h"
#include "forensic/sqlite_forensics.h"
#include "fs/apfs_container.h"
#include "fs/apfs_crypto.h"
#include "fs/bitlocker_fve.h"
#include "fs/bitlocker_unlock.h"
#include "fs/f2fs_parser.h"
#include "fs/iso9660_parser.h"
#include "fs/ldm_parser.h"
#include "fs/luks.h"
#include "fs/lvm_parser.h"
#include "fs/mft_record_view.h"
#include "fs/ntfs_logfile.h"
#include "fs/partition_scanner.h"
#include "fs/raid_detect.h"
#include "fs/refs_parser.h"
#include "fs/storage_spaces.h"
#include "fs/udf_parser.h"
#include "fs/ufs_parser.h"
#include "fs/vmfs_parser.h"
#include "fs/xfs_parser.h"
#include "fs/zfs_parser.h"
#include "io/vhd_source.h"
#include "recovery/media_repair.h"
#include "recovery/preview_reader.h"

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <string>
#include <utility>
#include <vector>

namespace byteback::fuzz {

// Filesystem, partition-table, and volume-manager fuzz dispatch over a bounded
// memory-backed DiskReader (<= 256 KiB, capped emitted record count, zero I/O).
inline void fuzzFsParsers(const uint8_t* data, size_t size) {
    if (!data || size < 2u) return;
    constexpr size_t kMaxBytes = 256u * 1024u;
    const uint8_t selector = data[0];
    const uint8_t* body = data + 1;
    const size_t bodySize = std::min<size_t>(size - 1u, kMaxBytes);
    const size_t padded = ((bodySize + 511u) / 512u) * 512u;
    std::vector<uint8_t> image(padded, 0);
    std::memcpy(image.data(), body, bodySize);

    DiskReader reader;
    reader.attachMemoryVolume(std::move(image), 512u);
    std::atomic<bool> running{true};
    size_t seen = 0;
    auto sink = [&](const FileRecord&) {
        if (++seen >= 512u) running.store(false, std::memory_order_relaxed);
    };

    switch (selector & 15u) {
        case 0: {
            PartitionScanner scanner(&reader);
            (void)scanner.parseTables();
            (void)scanner.parseMBR();
            (void)scanner.parseGPT();
            (void)scanner.parseAPM();
            (void)probeVolumeAt(reader, 0, 512u);
            break;
        }
        case 1: {
            NTFSParser parser;
            (void)parser.scanAt(reader, sink, &running, 0, padded, false);
            bool unread = false;
            (void)getMftRecordView(reader, 0, 0, &unread);
            (void)getMftRecordView(reader, 1, 0, &unread);
            const size_t rstrLen = std::min<size_t>(bodySize, 4096u);
            std::vector<uint8_t> rstrPage(body, body + rstrLen);
            LfsRestartInfo rstrInfo{};
            (void)parseLfsRestartPage(rstrPage.data(), rstrPage.size(), rstrInfo);
            NtfsLogHintCollector collector;
            scanNtfsLogFileHints(reader, 0, sink, &running, &collector);
            break;
        }
        case 2: {
            FATParser parser;
            (void)parser.scanAt(reader, sink, &running, 0);
            break;
        }
        case 3: {
            Ext4Parser parser;
            (void)parser.scanAt(reader, sink, &running, 0);
            break;
        }
        case 4: {
            (void)xfsDinodeCrcOk(body, std::min<size_t>(bodySize, 512u));
            XfsParser parser;
            if (parser.open(reader, 0)) {
                (void)parser.walkTree([](const std::string&, uint64_t, uint64_t, bool,
                                         const std::vector<std::pair<uint64_t, uint64_t>>&,
                                         int, int64_t) {});
            }
            break;
        }
        case 5: {
            BtrfsParser parser;
            (void)parser.scanAt(reader, sink, &running, 0, padded);
            std::vector<uint8_t> inflated;
            const size_t inLen = std::min<size_t>(bodySize, 4096u);
            (void)btrfs::btrfsInflateExtent(btrfs::kCompressZlib, body, inLen, inflated, 4096u);
            (void)btrfs::btrfsInflateExtent(btrfs::kCompressLzo, body, inLen, inflated, 4096u);
            (void)btrfs::btrfsInflateExtent(btrfs::kCompressZstd, body, inLen, inflated, 4096u);
            break;
        }
        case 6: {
            APFSParser parser;
            (void)parser.scanAt(reader, sink, &running, 0, padded);
            break;
        }
        case 7: {
            HFSParser parser;
            (void)parser.scanAt(reader, sink, &running, 0, padded);
            break;
        }
        case 8: {
            uint32_t bps = 0;
            uint32_t spc = 0;
            (void)probeRefsBoot(body, bodySize, bps, spc);
            RefsParser parser;
            (void)parser.scanAt(reader, sink, &running, 0, padded);
            break;
        }
        case 9: {
            (void)zfs::scanZfsAt(reader, sink, &running, 0, padded);
            if (bodySize >= 128u) {
                zfs::Blkptr bp{};
                zfs::decodeBlkptr(body, bp);
            }
            std::vector<std::pair<std::string, zfs::NvValue>> nvs;
            std::string nvErr;
            (void)zfs::parseNvlist(body, std::min<size_t>(bodySize, 16384u), nvs, nvErr);
            uint8_t lzjbOut[512]{};
            (void)zfs::lzjbDecompress(body, std::min<size_t>(bodySize, 512u),
                                      lzjbOut, sizeof(lzjbOut));
            break;
        }
        case 10: {
            f2fs::F2fsSuperblock sb{};
            (void)f2fs::probeF2fsSuperblock(reader, 0, sb);
            (void)f2fs::scanF2fsAt(reader, sink, &running, 0, padded);
            break;
        }
        case 11: {
            VmfsParser parser;
            if (parser.open(reader, 0)) {
                (void)parser.walkTree([](const std::string&, uint64_t, uint64_t, bool,
                                         const std::vector<std::pair<uint64_t, uint64_t>>&,
                                         int, int64_t) {});
                std::vector<std::pair<uint64_t, uint64_t>> freeRanges;
                (void)parser.freeFileBlockRanges(padded, freeRanges);
            }
            break;
        }
        case 12: {
            ufs::UfsSuperblock sb{};
            (void)ufs::probeUfsSuperblock(reader, 0, sb);
            (void)ufs::scanUfsAt(reader, sink, &running, 0, padded);
            break;
        }
        case 13: {
            Iso9660Parser parser;
            (void)parser.scanAt(reader, sink, &running, 0);
            break;
        }
        case 14: {
            (void)udfCrc16(body, std::min<size_t>(bodySize, 2048u));
            UdfParser parser;
            (void)parser.scanAt(reader, sink, &running, 0);
            break;
        }
        default: {
            Lvm2Pv pv{};
            (void)parseLvm2PvLabel(body, std::min<size_t>(bodySize, 512u), 1u, pv);
            Lvm2ThinSuperblock thinSb{};
            (void)parseLvm2ThinSuperblock(body, std::min<size_t>(bodySize, 4096u), thinSb);
            std::vector<Lvm2LinearLv> lvs;
            (void)listLvm2LinearLvs(reader, 0, lvs);

            LdmPrivhead ph{};
            (void)parseLdmPrivhead(body, std::min<size_t>(bodySize, 512u), ph);
            LdmPrt3 prt{};
            (void)parseLdmPrt3(body, std::min<size_t>(bodySize, 512u), prt);
            LdmDsk3 dsk{};
            (void)parseLdmDsk3(body, std::min<size_t>(bodySize, 512u), dsk);
            LdmCmp3 cmp{};
            (void)parseLdmCmp3(body, std::min<size_t>(bodySize, 512u), cmp);
            (void)looksLikeSpacedb(body, std::min<size_t>(bodySize, 512u));

            sspaces::DriveHeader ssHdr{};
            (void)sspaces::parseDriveHeader(body, std::min<size_t>(bodySize, 512u), ssHdr);
            std::vector<sspaces::JournalOverlayEntry> sjrn;
            (void)sspaces::parseParityJournalRecords(body, std::min<size_t>(bodySize, 16384u), sjrn);

            MdadmSuper1 md{};
            (void)parseMdadmSuper1(body, std::min<size_t>(bodySize, 4096u), md);
            ImsmSuper imsm{};
            (void)parseImsmSuper(body, std::min<size_t>(bodySize, 4096u), imsm);
            DdfHeader ddf{};
            (void)parseDdfHeader(body, std::min<size_t>(bodySize, 512u), ddf);
            break;
        }
    }
}

// ACR 2.0 camera video reconstruction, bitstream parsers, and BGC 2.0 gap-carving
// fuzz dispatch (strictly in-memory and attempt-budget bounded).
inline void fuzzVideoAndBgc(const uint8_t* data, size_t size) {
    if (!data || size < 2u) return;
    constexpr size_t kMaxBytes = 128u * 1024u;
    const uint8_t selector = data[0];
    const uint8_t* body = data + 1;
    const size_t bodySize = std::min<size_t>(size - 1u, kMaxBytes);

    carver::AvcSpsInfo avcSps{};
    (void)carver::parseAvcSpsInfo(body, bodySize, avcSps);
    carver::HevcSpsInfo hevcSps{};
    (void)carver::parseHevcSpsInfo(body, bodySize, hevcSps);

    uint8_t obuType = 0;
    uint64_t obuTotal = 0;
    size_t obuPayOff = 0;
    (void)carver::parseAv1ObuHeader(body, bodySize, obuType, obuTotal, obuPayOff);
    int av1Frames = 0;
    (void)carver::looksLikeAv1ObuStream(body, bodySize, &av1Frames);

    (void)carver::isUnfinalizedCameraMp4(body, bodySize);
    carver::UnfinalizedMp4Probe unfin{};
    (void)carver::probeUnfinalizedCameraMp4(body, bodySize, unfin);

    const carver::CameraProfile camProf = carver::detectCameraProfile(body, bodySize);
    (void)carver::scoreCameraClusterContinuation(camProf, body, bodySize,
                                                 static_cast<uint32_t>(selector & 31u),
                                                 (selector & 1u) != 0);

    uint64_t mdatOff = 0;
    uint64_t mdatLen = 0;
    (void)carver::locateMdatPayload(body, bodySize, mdatOff, mdatLen);
    carver::CodecProfile refProf;
    (void)carver::harvestReferenceProfile(body, bodySize, refProf);
    carver::MoovSampleIndex moovIdx;
    (void)carver::parseMoovSampleIndex(body, bodySize, moovIdx);

    std::vector<uint8_t> hvccOut;
    const size_t paramLen = std::min<size_t>(bodySize, 4096u);
    (void)carver::buildHevcDecoderConfigRecord(
        std::vector<uint8_t>(body, body + paramLen), hvccOut);

    carver::VideoReconstructor vr;
    (void)vr.classifyAvc(body, bodySize);
    (void)carver::analyzeAvcMdatPayload(body, bodySize);
    (void)carver::analyzeHevcMdatPayload(body, bodySize);
    (void)carver::analyzeProResMdatPayload(body, bodySize);
    (void)carver::analyzeMjpegMdatPayload(body, bodySize);
    if (bodySize <= 32768u) {
        (void)vr.reconstructCameraClip(body, bodySize, nullptr, 4096u);
    }

    (void)carver::locateJpegBreakOffset(body, bodySize);
    (void)carver::locatePngBreakOffset(body, bodySize);
    size_t gapStart = 0;
    size_t gapLen = 0;
    (void)carver::solveZipBifragmentAlgebraic(body, bodySize, gapStart, gapLen);
    (void)carver::solvePdfBifragmentAlgebraic(body, bodySize, gapStart, gapLen);

    if (bodySize >= 64u && bodySize <= 16384u) {
        std::function<int(const uint8_t*, size_t)> validator;
        switch (selector & 3u) {
            case 0: validator = carver::validateJpeg; break;
            case 1: validator = carver::validatePng; break;
            case 2: validator = carver::validateZip; break;
            default: validator = carver::validatePdf; break;
        }
        const size_t maxGap = std::min<size_t>(bodySize / 2u, 4096u);
        (void)bifragmentedGapCarve(body, bodySize, 0u, bodySize, maxGap,
                                   validator, 512u, 16u, nullptr);
    }
}

// Container, validator, structural carver, media repair, video probe, and
// preview-reader fuzz dispatch (strictly in-memory, <= 128 KiB).
inline void fuzzPreviewAndContainers(const uint8_t* data, size_t size) {
    if (!data || size < 2u) return;
    constexpr size_t kMaxBytes = 128u * 1024u;
    const uint8_t selector = data[0];
    const uint8_t* body = data + 1;
    const size_t bodySize = std::min<size_t>(size - 1u, kMaxBytes);

    // Virtual disk & forensic container header/payload extractors.
    std::vector<uint8_t> payload;
    std::string err;
    (void)extractVhdPayload(body, bodySize, payload, err);
    (void)extractFixedVhdPayload(body, bodySize, payload, err);
    (void)isEncryptedDmg(body, bodySize);
    (void)carver::parseExtendedFormat("e01", body, bodySize);
    (void)carver::parseProFormat("l01", body, bodySize);

    // Fast Object Validators + BGC 2.0 algebraic/break-offset solvers.
    (void)carver::detectMagicExtension(body, bodySize);
    (void)carver::validateJpeg(body, bodySize);
    (void)carver::validatePng(body, bodySize);
    (void)carver::validateZip(body, bodySize);
    (void)carver::validatePdf(body, bodySize);
    (void)carver::validateGzip(body, bodySize);
    (void)carver::validateBmp(body, bodySize);
    (void)carver::validateMpegTs(body, bodySize);
    (void)carver::locateJpegBreakOffset(body, bodySize);
    (void)carver::locatePngBreakOffset(body, bodySize);
    size_t gapStart = 0;
    size_t gapLen = 0;
    (void)carver::solveZipBifragmentAlgebraic(body, bodySize, gapStart, gapLen);
    (void)carver::solvePdfBifragmentAlgebraic(body, bodySize, gapStart, gapLen);

    // Core structural parsers.
    (void)carver::parseRtf(body, bodySize);
    (void)carver::parseMpegTs(body, bodySize);
    (void)carver::parseSevenZip(body, bodySize);
    (void)carver::parseZipFamily(body, bodySize);
    (void)carver::parseMp4Mov(body, bodySize);
    carver::BoxHeaderReader boxReader = [&](uint64_t off, uint32_t len, uint8_t* out) -> bool {
        if (len == 0u) return true;
        if (!out || off > static_cast<uint64_t>(bodySize) ||
            static_cast<uint64_t>(len) > static_cast<uint64_t>(bodySize) - off) {
            return false;
        }
        std::memcpy(out, body + static_cast<size_t>(off), len);
        return true;
    };
    (void)carver::parseIsobmffBounded(body, std::min<size_t>(bodySize, 4096u),
                                      0u, bodySize, boxReader);
    (void)carver::parseSqliteDb(body, bodySize);
    (void)carver::parseTiff(body, bodySize);
    (void)carver::parseRiff(body, bodySize);
    (void)carver::parseOle2(body, bodySize);

    // Key extended & pro format parsers (magic-gated fast bails on mismatch).
    static constexpr const char* kExtendedSampleExts[] = {
        "vmdk", "qcow2", "vhdx", "kdbx", "asar", "avro", "gguf", "safetensors",
    };
    for (const char* ext : kExtendedSampleExts) {
        (void)carver::parseExtendedFormat(ext, body, bodySize);
    }

    // Opt-in media repairers.
    (void)repair::repairJpeg(body, bodySize);
    (void)repair::repairPng(body, bodySize);
    (void)repair::repairTiffRaw(body, bodySize);

    // Video reconstructor & codec probes.
    carver::VideoReconstructor vr;
    (void)vr.classifyAvc(body, bodySize);
    carver::AvcSpsInfo avcSps{};
    (void)carver::parseAvcSpsInfo(body, bodySize, avcSps);
    carver::HevcSpsInfo hevcSps{};
    (void)carver::parseHevcSpsInfo(body, bodySize, hevcSps);
    (void)carver::analyzeAvcMdatPayload(body, bodySize);
    (void)carver::analyzeHevcMdatPayload(body, bodySize);
    (void)carver::isUnfinalizedCameraMp4(body, bodySize);
    (void)carver::looksLikeAv1ObuStream(body, bodySize);

    // Preview reader over a memory-backed DiskReader.
    const size_t padded = ((bodySize + 511u) / 512u) * 512u;
    std::vector<uint8_t> image(padded, 0);
    std::memcpy(image.data(), body, bodySize);

    static constexpr const char* kNames[] = {
        "sample.jpg", "sample.png", "sample.pdf", "sample.mp4",
        "sample.txt", "sample.bin", "sample.webp", "sample.tiff",
    };
    DiskReader reader;
    reader.attachMemoryVolume(std::move(image), 512u);
    FileRecord rec;
    rec.id = 1;
    rec.name = kNames[selector & 7u];
    rec.path = "/" + rec.name;
    rec.sizeBytes = bodySize;
    rec.startSector = 0;
    (void)readFilePreview(reader, rec);
}

// Crypto header probes & forensic artifact decoders (strictly zero KDF loops
// and zero disk I/O so libFuzzer stays fast).
inline void fuzzCryptoAndForensics(const uint8_t* data, size_t size) {
    if (!data || size < 2u) return;
    constexpr size_t kMaxBytes = 128u * 1024u;
    const uint8_t selector = data[0];
    const uint8_t* body = data + 1;
    const size_t bodySize = std::min<size_t>(size - 1u, kMaxBytes);

    // BitLocker FVE boot/metadata header parser + recovery key normalizer.
    BitLockerFveInfo fveInfo{};
    const uint8_t* metaPtr = (bodySize > 512u) ? (body + 512u) : nullptr;
    const size_t metaLen = (bodySize > 512u) ? (bodySize - 512u) : 0u;
    (void)parseBitLockerFve(body, bodySize, metaPtr, metaLen, fveInfo);
    (void)bitLockerMethodName(fveInfo.encryptionMethod);
    const std::string recInput(reinterpret_cast<const char*>(body),
                               std::min<size_t>(bodySize, 128u));
    (void)normalizeBitLockerRecoveryPassword(recInput);

    // LUKS1 & LUKS2 header probes.
    (void)looksLikeLuks1(body, bodySize);
    (void)looksLikeLuks2(body, bodySize);

    // Linux eCryptFS file header & Tag-70 filename parser (no KDF).
    (void)ecryptfs::isEcryptFsFileHeader(body, bodySize);
    ecryptfs::FileHeader ecHdr{};
    (void)ecryptfs::parseFileHeader(body, bodySize, ecHdr);
    {
        static constexpr uint8_t kDummyFnek[16] = {
            0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
            0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F,
        };
        const std::string encName = std::string(ecryptfs::kFnekPrefix) +
            std::string(reinterpret_cast<const char*>(body), std::min<size_t>(bodySize, 128u));
        std::string plainName;
        (void)ecryptfs::decryptFilename(encName, kDummyFnek, sizeof(kDummyFnek), plainName);
    }

    // APFS FileVault2 keybag & DER KEKBLOB / VEKBLOB decoders (no PBKDF2).
    std::vector<apfs::KeybagEntry> kbEntries;
    (void)apfs::parseKeybag(body, bodySize, kbEntries);
    apfs::KekBlob kekBlob{};
    (void)apfs::decodeKekBlob(body, std::min<size_t>(bodySize, 4096u), kekBlob);
    apfs::VekBlob vekBlob{};
    (void)apfs::decodeVekBlob(body, std::min<size_t>(bodySize, 4096u), vekBlob);

    // Encrypted DMG header probe.
    (void)isEncryptedDmg(body, bodySize);

    // Memory-backed volume crypto probes (WD Bridge, BitLocker ClearKey,
    // APFS encryption flag, OpenZFS native encryption probe — zero KDF).
    const size_t padded = ((bodySize + 511u) / 512u) * 512u;
    std::vector<uint8_t> image(padded, 0);
    std::memcpy(image.data(), body, bodySize);
    DiskReader reader;
    reader.attachMemoryVolume(std::move(image), 512u);

    wd_bridge::KeyblockInfo wdKb{};
    (void)wd_bridge::detectWdKeyblock(reader, wdKb);
    (void)unlockBitLockerWithClearKey(reader, 0u);
    bool apfsEnc = false;
    uint8_t apfsVolUuid[16]{};
    (void)probeApfsVolumeEncryption(reader, 0u, apfsEnc, apfsVolUuid);
    (void)zfs::isZfsDatasetEncrypted(reader, 0u, padded);

    // Forensics: Apple typedstream, SQLite DB/WAL, EXIF, and Hex Templates.
    (void)forensic::extractAppleTypedstreamText(body, std::min<size_t>(bodySize, 16384u));
    (void)carver::parseSqliteDb(body, bodySize);
    (void)carver::parseExtendedFormat("wal", body, bodySize);
    (void)carver::extractJpegExifUnix(body, bodySize);

    const uint32_t tplLen = static_cast<uint32_t>(std::min<size_t>(bodySize, 8192u));
    const HexTemplateResult detected = detectHexTemplate(body, tplLen);
    if (detected.matched) {
        (void)hexTemplateToJson(detected);
    }
    static constexpr const char* kTemplates[] = {
        "mbr", "gpt", "ntfs_boot", "mft_record", "fat32_bpb", "exfat_boot",
        "ext4_superblock", "xfs_superblock", "btrfs_superblock", "apfs_nxsb",
        "bitlocker_fve", "luks", "pe", "elf",
    };
    const HexTemplateResult decoded =
        decodeHexTemplate(body, tplLen, kTemplates[selector % 14u]);
    if (decoded.matched) {
        (void)hexTemplateToJson(decoded);
    }
}

// Backward-compatible entry points preserved for existing fuzzers & tests.
inline void runFsParserFuzz(const uint8_t* data, size_t size) {
    fuzzFsParsers(data, size);
}

inline void runPreviewAndContainerFuzz(const uint8_t* data, size_t size) {
    fuzzPreviewAndContainers(data, size);
}

} // namespace byteback::fuzz
