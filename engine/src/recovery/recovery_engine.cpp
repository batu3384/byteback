#include "byteback_recovery.h"
#include "byteback_memory.h"
#include "recovery/path_util.h"
#include "recovery/validation.h"
#include "crypto/byteback_aes.h"
#include "crypto/byteback_md5.h"
#include "crypto/byteback_sha256.h"
#include "fs/ntfs_util.h"
#include "fs/ntfs_wof.h"
#include "fs/ntfs_efs_dedup.h"
#include "fs/vss_scanner.h"
#include "fs/virtual_raid.h"
#include "byteback_fs.h"
#include "fs/zfs_parser.h"
#include "scan/discovery_sources.h"
#include "carver/video_reconstructor.h"
#include "io/volume_mapper_win.h"
#include "io/hex_bind.h"
#include "zlib.h"
#include "zstd.h"
#include <fstream>
#include <iostream>
#include <filesystem>
#include <algorithm>
#include <cstring>

namespace byteback {

namespace {

bool destReady(RecoveryResult& result, const std::string& destDir) {
    if (!destDirIsSafe(destDir)) {
        result.error = "unsafe destination directory";
        return false;
    }
    return true;
}

bool applyUniquePath(RecoveryResult& result, const std::string& destDir, const std::string& name) {
    result.destPath = uniqueDestPath(destDir, name);
    if (result.destPath.empty()) {
        result.error = "too many name collisions in destination";
        return false;
    }
    return true;
}

// Bisect a failing read down to single sectors so one bad sector loses a
// sector, not the whole chunk (same policy as imager/carver). Failed leaves
// are zero-filled in place; zeroFilled marks that it happened.
void resilientRead(DiskReader& reader, uint64_t off, uint32_t want, uint8_t* dst,
                   uint32_t sectorSize, bool& zeroFilled) {
    struct Sub { uint64_t off; uint32_t len; };
    std::vector<Sub> stack{{off, want}};
    while (!stack.empty()) {
        const Sub s = stack.back();
        stack.pop_back();
        auto res = reader.readBytes(s.off, s.len, dst + (s.off - off));
        const bool ok = res.success && res.bytesRead >= s.len;
        if (!ok && s.len > sectorSize) {
            uint32_t half = (s.len / 2) / sectorSize * sectorSize;
            if (half == 0) half = sectorSize;
            stack.push_back({s.off + half, s.len - half});
            stack.push_back({s.off, half});
            continue;
        }
        if (res.paddedZeros) zeroFilled = true;
        if (!ok) {
            std::memset(dst + (s.off - off), 0, s.len);
            zeroFilled = true;
        }
    }
}

void finishRecoverWrite(RecoveryResult& result, uint64_t bytes, const std::string& md5,
                        const FileRecord& record, bool cancelled, bool writeFailed = false,
                        const std::string& sha256 = {}, bool repairEnabled = false) {
    result.bytesRecovered = bytes;
    result.md5Hash = md5;
    result.sha256Hash = sha256;
    if (writeFailed) {
        result.success = false;
        if (result.error.empty()) result.error = "destination write failed";
        return;
    }
    // A cancel (or a run table that ends short) must not masquerade as a
    // successful recovery: the partial file on disk is not the payload the
    // record describes.
    if (cancelled && bytes < record.sizeBytes) {
        result.success = false;
        result.cancelled = true;
        if (result.error.empty()) result.error = "recovery cancelled; output is incomplete";
        return;
    }
    if (result.zeroFilled) {
        result.success = false;
        if (result.error.empty()) result.error = "short or padded read; output is incomplete";
        return;
    }
    if (bytes > 0 && result.allZeros) {
        // Every byte read back as zero: on TRIMmed SSDs this is the mark of
        // destroyed data, not a successful recovery.
        result.success = false;
        if (result.error.empty())
            result.error = "recovered content is entirely zeros (TRIMmed or overwritten)";
        return;
    }
    result.success = true;
    applyPostRecoveryValidation(result, record, repairEnabled);
}

} // namespace

namespace {

// CA-031: record.sizeBytes crosses a trust boundary (hostile/corrupt MFT or
// carve metadata). Clamp the claimed size to what the evidence actually
// supports: the total span of the record's data runs; when no runs exist, a
// hard sanity ceiling. A claimed 2^40 used to reach inflated.resize() and die
// on std::bad_alloc.
// The runs are the evidence: trust their full span (large VHD/PST/video
// files legitimately exceed any fixed ceiling). The ceiling only guards a
// record with NO runs backing its size claim.
constexpr uint64_t kMaxRecoveryClaimBytes = 4ull << 40; // 4 TiB absolute ceiling

uint64_t evidenceClampedSize(const FileRecord& record, uint32_t sectorSize) {
    uint64_t cap = record.runs.empty() ? (16ull << 30) : kMaxRecoveryClaimBytes;
    if (!record.runs.empty()) {
        uint64_t span = 0;
        bool first = true;
        for (const auto& run : record.runs) {
            const uint64_t skip = first ? record.startByteOffset : 0;
            first = false;
            span += dataRunPayloadBytes(run, sectorSize, skip);
        }
        cap = std::min(cap, span);
    }
    return std::min<uint64_t>(record.sizeBytes, cap);
}

// Sequential/seekable logical byte reader over a FileRecord's residentData or multi-run extents.
// Amortizes run traversal to O(1) for sequential streaming (WOF chunks, EFS 64 KiB chunks).
struct RecordStreamCursor {
    DiskReader* reader = nullptr;
    const FileRecord* record = nullptr;
    uint32_t sectorSize = 512;
    bool* zeroFilled = nullptr;

    size_t curRun = 0;
    uint64_t curRunLogicalStart = 0;
    uint64_t totalSpan = 0;

    RecordStreamCursor(DiskReader& r, const FileRecord& rec, uint32_t ss, bool& zf)
        : reader(&r), record(&rec), sectorSize(ss ? ss : 512u), zeroFilled(&zf) {
        if (!record->residentData.empty()) {
            totalSpan = record->residentData.size();
        } else {
            for (const auto& run : record->runs) {
                const uint64_t rb = dataRunPayloadBytes(run, sectorSize, 0);
                totalSpan = (totalSpan > UINT64_MAX - rb) ? UINT64_MAX : (totalSpan + rb);
            }
        }
    }

    bool readAt(uint64_t logicalOff, uint32_t len, uint8_t* dst) {
        if (len == 0) return true;
        if (!dst || logicalOff > totalSpan || len > totalSpan - logicalOff) return false;
        if (!record->residentData.empty()) {
            std::memcpy(dst, record->residentData.data() + static_cast<size_t>(logicalOff), len);
            return true;
        }
        if (!reader || (!reader->isOpen() && !reader->hasRaidBackend())) return false;

        if (logicalOff < curRunLogicalStart) {
            curRun = 0;
            curRunLogicalStart = 0;
        }
        while (curRun < record->runs.size()) {
            const uint64_t rLen = dataRunPayloadBytes(record->runs[curRun], sectorSize, 0);
            if (logicalOff < curRunLogicalStart + rLen) break;
            curRunLogicalStart += rLen;
            ++curRun;
        }

        uint32_t done = 0;
        uint64_t pos = logicalOff;
        size_t idx = curRun;
        uint64_t runStart = curRunLogicalStart;
        while (done < len && idx < record->runs.size()) {
            const auto& run = record->runs[idx];
            const uint64_t rLen = dataRunPayloadBytes(run, sectorSize, 0);
            if (rLen == 0) { ++idx; continue; }
            const uint64_t inRun = pos - runStart;
            const uint32_t take = static_cast<uint32_t>(
                std::min<uint64_t>(len - done, rLen - inRun));
            if (run.startSector == UINT64_MAX) {
                std::memset(dst + done, 0, take);
            } else {
                const uint64_t diskOff = run.startSector * static_cast<uint64_t>(sectorSize) + inRun;
                resilientRead(*reader, diskOff, take, dst + done, sectorSize, *zeroFilled);
            }
            done += take;
            pos += take;
            if (pos >= runStart + rLen) {
                runStart += rLen;
                ++idx;
            }
        }
        curRun = idx;
        curRunLogicalStart = runStart;
        return done == len;
    }
};

// Decompress at least `needBytes` of a Btrfs compressed extent (handling CoW sub-extents
// where the on-disk compressed extent's full ram_bytes exceeds `byteOffset + byteCount`).
bool inflateBtrfsExtentPrefix(uint8_t codec, const uint8_t* in, size_t inSize,
                              uint64_t needBytes, std::vector<uint8_t>& out) {
    out.clear();
    if (!in || inSize == 0 || needBytes == 0 || needBytes > (64ull << 20)) return false;

    if (btrfs::btrfsInflateExtent(codec, in, inSize, out, static_cast<size_t>(needBytes))) {
        return true;
    }

    if (codec == btrfs::kCompressZlib) {
        out.assign(static_cast<size_t>(needBytes), 0);
        z_stream zs{};
        zs.next_in = const_cast<Bytef*>(reinterpret_cast<const Bytef*>(in));
        zs.avail_in = static_cast<uInt>(inSize);
        zs.next_out = reinterpret_cast<Bytef*>(out.data());
        zs.avail_out = static_cast<uInt>(needBytes);
        if (inflateInit(&zs) != Z_OK) {
            out.clear();
            return false;
        }
        const int rc = inflate(&zs, Z_NO_FLUSH);
        const uLong got = zs.total_out;
        inflateEnd(&zs);
        if ((rc == Z_OK || rc == Z_STREAM_END || rc == Z_BUF_ERROR) && got >= needBytes) {
            out.resize(static_cast<size_t>(got));
            return true;
        }
        out.clear();
        return false;
    }

    if (codec == btrfs::kCompressZstd) {
        const unsigned long long frameSz = ZSTD_getFrameContentSize(in, inSize);
        if (frameSz != ZSTD_CONTENTSIZE_ERROR && frameSz != ZSTD_CONTENTSIZE_UNKNOWN &&
            frameSz >= needBytes && frameSz <= (64ull << 20)) {
            out.assign(static_cast<size_t>(frameSz), 0);
            const size_t got = ZSTD_decompress(out.data(), out.size(), in, inSize);
            if (!ZSTD_isError(got) && got >= needBytes) {
                out.resize(got);
                return true;
            }
            out.clear();
            return false;
        }
        ZSTD_DStream* ds = ZSTD_createDStream();
        if (!ds) return false;
        ZSTD_initDStream(ds);
        out.assign(static_cast<size_t>(needBytes), 0);
        ZSTD_inBuffer zin{in, inSize, 0};
        ZSTD_outBuffer zout{out.data(), out.size(), 0};
        bool ok = false;
        while (zout.pos < zout.size) {
            const size_t ret = ZSTD_decompressStream(ds, &zout, &zin);
            if (ZSTD_isError(ret)) break;
            if (zout.pos >= needBytes) { ok = true; break; }
            if (ret == 0 || zin.pos >= zin.size) break;
        }
        ZSTD_freeDStream(ds);
        if (ok) {
            out.resize(zout.pos);
            return true;
        }
        out.clear();
        return false;
    }

    if (codec == btrfs::kCompressLzo) {
        // Btrfs LZO stores independent 4 KiB pages; round up to full page boundary.
        const uint64_t pageRounded = (needBytes + 4095ull) & ~4095ull;
        if (pageRounded <= (64ull << 20) &&
            btrfs::btrfsInflateExtent(codec, in, inSize, out, static_cast<size_t>(pageRounded))) {
            return true;
        }
    }

    out.clear();
    return false;
}

bool decodeHexString(const std::string& hexStr, std::vector<uint8_t>& out) {
    out.clear();
    if (hexStr.empty() || (hexStr.size() % 2) != 0) return false;
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    out.reserve(hexStr.size() / 2);
    for (size_t i = 0; i < hexStr.size(); i += 2) {
        const int hi = nib(hexStr[i]);
        const int lo = nib(hexStr[i + 1]);
        if (hi < 0 || lo < 0) {
            out.clear();
            return false;
        }
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

} // namespace

// Exported API (byteback_recovery.h) — body shares discovery_sources.h list.
bool isDiscoveryOnlySource(const std::string& source) {
    return isDiscoverySourceName(source);
}

bool bindReaderForRecord(DiskReader& reader, const FileRecord& rec, int driveIndex,
                         std::shared_ptr<VirtualVolume> raid, std::string& err,
                         const std::string& volumePath) {
    err.clear();
    const std::string vss = vssDevicePathFromRecord(rec);
    if (!vss.empty()) {
        if (!reader.openVolumePath(vss)) {
            err = "VSS volume not available";
            return false;
        }
        return true;
    }
    if (driveIndex == -1) {
        if (!raid) {
            err = "RAID array not assembled";
            return false;
        }
        reader.setRaidBackend(raid);
        return true;
    }
    if (!volumePath.empty()) {
        if (isWin32VolumeDevicePath(volumePath)) {
            if (!reader.openVolumePath(volumePath)) {
                err = "volume device not available";
                return false;
            }
            return true;
        }
        if (volumePath.size() >= 4 && volumePath.compare(0, 4, "\\\\.\\") == 0) {
            err = "volume device not available";
            return false;
        }
        if (!reader.attachEvidenceImage(volumePath, &err)) {
            if (err.empty()) err = "image not available";
            return false;
        }
        return true;
    }
    if (driveIndex < 0) {
        err = "Disk is not open";
        return false;
    }
    if (!reader.openDrive(driveIndex)) {
        err = "could not open PhysicalDrive";
        return false;
    }
    return true;
}

void applyBoundFvek(DiskReader& dest, const DiskReader& src, const FileRecord& rec) {
    if (!vssDevicePathFromRecord(rec).empty()) return;
    dest.copyXtsFvekFrom(src);
}

RecoveryEngine::RecoveryEngine() {}
RecoveryEngine::~RecoveryEngine() {}

bool loadRecoverRecord(MetadataStore& store, int64_t scanId, int64_t fileId,
                       FileRecord& out, std::string& err) {
    if (scanId <= 0 || fileId <= 0) {
        err = "scan and file id required";
        return false;
    }
    out = store.getFileById(fileId, scanId);
    if (out.id <= 0) {
        err = "file id not in scan";
        return false;
    }
    return true;
}

// ---- 1B recovery materialization -------------------------------------------
// Parse the flat reconstruction parameter JSON written by the scan-time pass.
// Format fixed by analyzeAvcMdatPayload + runVideoReconstructionPass.
struct ReconParams {
    uint32_t width = 0, height = 0, timescale = 90000, frameDuration = 3000;
    std::vector<uint8_t> spsPps;
    struct Frame { uint64_t off; uint32_t len; bool key; int track = 0; };
    std::vector<Frame> frames;
    uint64_t srcByteOff = 0;
    uint64_t mdatPayloadOff = 0;
    // Fragmented streams: physical (diskOffset, length) pieces whose
    // concatenation forms the logical stream frames index into. Empty for
    // contiguous carves — then srcByteOff+mdatPayloadOff is the single piece.
    struct Chunk { uint64_t diskOff; uint32_t len; };
    std::vector<Chunk> chunks;
    carver::CodecProfile::Codec codec = carver::CodecProfile::Avc;
    std::string proresFourcc = "apcn";
};

bool parseReconJson(const std::string& j, ReconParams& p) {
    if (j.empty()) return false;
    auto numberAfter = [&](const char* key, uint64_t& out) -> bool {
        const std::string pat = std::string("\"") + key + "\":";
        const size_t at = j.find(pat);
        if (at == std::string::npos) return false;
        out = std::strtoull(j.c_str() + at + pat.size(), nullptr, 10);
        return true;
    };
    uint64_t v = 0;
    if (!numberAfter("width", v) || v == 0) return false;
    p.width = static_cast<uint32_t>(v);
    if (!numberAfter("height", v) || v == 0) return false;
    p.height = static_cast<uint32_t>(v);
    if (numberAfter("timescale", v)) p.timescale = static_cast<uint32_t>(v);
    if (numberAfter("frameDuration", v)) p.frameDuration = static_cast<uint32_t>(v);
    if (j.find("\"codec\":\"hevc\"") != std::string::npos) p.codec = carver::CodecProfile::Hevc;
    else if (j.find("\"codec\":\"prores\"") != std::string::npos) p.codec = carver::CodecProfile::ProRes;
    else if (j.find("\"codec\":\"mjpeg\"") != std::string::npos) p.codec = carver::CodecProfile::Mjpeg;
    else p.codec = carver::CodecProfile::Avc;
    {
        const std::string pfKey = "\"proresFourcc\":\"";
        const size_t ps = j.find(pfKey);
        if (ps != std::string::npos && ps + pfKey.size() + 4 <= j.size()) {
            p.proresFourcc = j.substr(ps + pfKey.size(), 4);
        }
    }
    if (!numberAfter("srcByteOff", p.srcByteOff)) return false;
    if (!numberAfter("mdatPayloadOff", p.mdatPayloadOff)) return false;

    const std::string hexKey = "\"spsPpsHex\":\"";
    const size_t hs = j.find(hexKey);
    if (hs == std::string::npos) return false;
    const size_t he = j.find('"', hs + hexKey.size());
    if (he == std::string::npos) return false;
    const std::string hexStr = j.substr(hs + hexKey.size(), he - hs - hexKey.size());
    for (size_t i = 0; i + 1 < hexStr.size(); i += 2) {
        auto nib = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            return -1;
        };
        const int hi = nib(hexStr[i]), lo = nib(hexStr[i + 1]);
        if (hi < 0 || lo < 0) return false;
        p.spsPps.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }

    const size_t fa = j.find("\"frames\":[");
    if (fa == std::string::npos) return false;
    const char* cur = j.c_str() + fa + 10;
    while (*cur) {
        while (*cur && *cur != '[' && *cur != ']') ++cur;
        if (*cur != '[') break;
        ++cur;
        char* end = nullptr;
        const uint64_t off = std::strtoull(cur, &end, 10);
        if (end == cur || *end != ',') break;
        cur = end + 1;
        const uint64_t len = std::strtoull(cur, &end, 10);
        if (end == cur || *end != ',') break;
        cur = end + 1;
        const long key = std::strtol(cur, &end, 10);
        int track = 0;
        if (end && *end == (char)0x2c) {
            char* tend = nullptr;
            track = static_cast<int>(std::strtol(end + 1, &tend, 10));
        }
        if (len == 0 || len > (64u << 20)) return false;
        p.frames.push_back({off, static_cast<uint32_t>(len), key != 0, track});
        while (*cur && *cur != ']') ++cur;
        if (*cur == ']') ++cur;
    }
    // Optional physical chunk table for fragmented streams.
    const size_t ca = j.find("\"chunks\":[");
    if (ca != std::string::npos) {
        const char* cc = j.c_str() + ca + 10;
        while (*cc) {
            while (*cc && *cc != (char)0x5b && *cc != (char)0x5d) ++cc;
            if (*cc != (char)0x5b) break;
            ++cc;
            char* end = nullptr;
            const uint64_t d = std::strtoull(cc, &end, 10);
            if (end == cc || *end != (char)0x2c) break;
            cc = end + 1;
            const uint64_t l = std::strtoull(cc, &end, 10);
            if (end == cc) break;
            if (l == 0 || l > (256ull << 20)) return false;
            p.chunks.push_back({d, static_cast<uint32_t>(l)});
            while (*cc && *cc != (char)0x5d) ++cc;
            if (*cc == (char)0x5d) ++cc;
        }
    }
    const bool needsSps = (p.codec == carver::CodecProfile::Avc || p.codec == carver::CodecProfile::Hevc);
    return !p.frames.empty() && (!needsSps || !p.spsPps.empty());
}

// Read `len` bytes of the logical stream at `logicalOff`. Fragmented
// streams resolve through the chunk table; contiguous ones through the
// single implicit chunk at srcByteOff+mdatPayloadOff.
bool readLogicalStream(DiskReader& reader, const ReconParams& params,
                       uint64_t logicalOff, uint32_t len, uint8_t* out) {
    uint64_t base = 0;
    uint32_t written = 0;
    const bool fragmented = !params.chunks.empty();
    const size_t count = fragmented ? params.chunks.size() : 1;
    for (size_t i = 0; i < count && written < len; ++i) {
        const uint64_t chunkLen = fragmented ? params.chunks[i].len : UINT64_MAX;
        const uint64_t chunkDisk = fragmented ? params.chunks[i].diskOff
                                              : params.srcByteOff + params.mdatPayloadOff;
        if (logicalOff < base + chunkLen) {
            const uint64_t inChunk = logicalOff - base;
            const uint32_t avail = static_cast<uint32_t>(std::min<uint64_t>(chunkLen - inChunk, len - written));
            auto res = reader.readBytes(chunkDisk + inChunk, avail, out + written);
            if (!res.success || res.bytesRead < avail) return false;
            written += avail;
            logicalOff += avail;
        }
        base += chunkLen;
    }
    return written == len;
}

// Rebuild [ftyp][mdat][moov] by re-reading frame bytes from the source disk.
RecoveryResult recoverReconstructedVideo(DiskReader& reader, const FileRecord& record,
                                         const std::string& destDir, RecoveryEngine::ProgressCallback onProgress,
                                         std::atomic<bool>* isRunning) {
    RecoveryResult result;
    result.success = false;

    ReconParams params;
    if (!parseReconJson(record.reconstructJson, params)) {
        result.error = "reconstruction parameters missing or corrupt";
        return result;
    }
    if (!reader.isOpen() && !reader.hasRaidBackend()) {
        result.error = "Disk is not open";
        return result;
    }

    // Stream frames directly from source disk into [ftyp][64-bit mdat][moov]
    // without allocating the whole video in RAM (supports multi-GiB 4K/60fps clips).
    uint64_t totalLen = 0;
    for (const auto& f : params.frames) totalLen += f.len;
    if (totalLen == 0 || totalLen > (64ull << 30)) {
        result.error = "reconstruction size out of bounds";
        return result;
    }

    carver::CodecProfile profile;
    profile.codec = params.codec;
    profile.proresFourcc = params.proresFourcc;
    profile.width = params.width;
    profile.height = params.height;
    profile.timescale = params.timescale;
    profile.frameDuration = params.frameDuration;
    profile.spsPps = params.spsPps;

    std::vector<carver::VideoFrame> frames;
    frames.reserve(params.frames.size());
    for (const auto& f : params.frames) {
        carver::VideoFrame vf;
        vf.offset = f.off;
        vf.length = f.len;
        vf.keyframe = f.key;
        vf.track = f.track;
        frames.push_back(vf);
    }

    std::filesystem::create_directories(utf8Path(destDir));
    if (!applyUniquePath(result, destDir, record.name)) return result;
    std::ofstream outFile(utf8Path(result.destPath), std::ios::binary | std::ios::out | std::ios::trunc);
    if (!outFile.is_open()) {
        result.error = "Could not open destination file: " + result.destPath;
        return result;
    }

    crypto::Md5 md5ctx;
    crypto::Sha256 sha256ctx;
    uint64_t streamedBytes = 0;
    bool cancelled = false;
    bool readErr = false;
    bool writeErr = false;

    carver::VideoReconstructor rec;
    uint64_t writtenTotal = 0;
    const bool assembled = rec.assembleMovieStreaming(
        profile, frames,
        [&](const carver::VideoFrame& vf, std::vector<uint8_t>& buf) -> bool {
            if (isRunning && !(*isRunning)) { cancelled = true; return false; }
            buf.resize(vf.length);
            if (!readLogicalStream(reader, params, vf.offset, vf.length, buf.data())) {
                readErr = true;
                return false;
            }
            return true;
        },
        [&](const uint8_t* data, size_t len) -> bool {
            if (isRunning && !(*isRunning)) { cancelled = true; return false; }
            outFile.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));
            if (!outFile.good()) { writeErr = true; return false; }
            md5ctx.update(data, len);
            sha256ctx.update(data, len);
            streamedBytes += len;
            if (onProgress && (streamedBytes % (1u << 20) < len)) {
                onProgress(std::min<uint64_t>(streamedBytes, totalLen), totalLen);
            }
            return true;
        },
        &writtenTotal);

    outFile.flush();
    const bool writeFailed = writeErr || !outFile.good();
    outFile.close();
    if (!assembled || writeFailed || outFile.fail()) {
        std::error_code ec;
        std::filesystem::remove(utf8Path(result.destPath), ec);
        if (cancelled) result.error = "cancelled";
        else if (readErr) result.error = "source read failed during reconstruction";
        else if (writeFailed) result.error = "destination write failed";
        else result.error = "movie assembly failed";
        return result;
    }
    result.success = true;
    result.bytesRecovered = writtenTotal;
    result.md5Hash = md5ctx.finalHex();
    result.sha256Hash = sha256ctx.finalHex();
    if (onProgress) onProgress(writtenTotal, writtenTotal);
    return result;
}

RecoveryResult RecoveryEngine::recoverFile(DiskReader& reader, const FileRecord& record,
                                            const std::string& destDir, RecoveryEngine::ProgressCallback onProgress,
                                            std::atomic<bool>* isRunning, bool repairEnabled) {
    RecoveryResult result;
    result.success = false;
    result.bytesRecovered = 0;

    if (!destReady(result, destDir)) return result;

    if (isDiscoveryOnlySource(record.source)) {
        result.error = "discovery-only record; no recoverable data";
        return result;
    }

    if (record.reconstructed) {
        return recoverReconstructedVideo(reader, record, destDir, onProgress, isRunning);
    }

    // Transparent streaming NTFS WOF CompactOS recovery (4K/8K/16K XPRESS, 32K LZX).
    // Streams chunk-by-chunk directly to outFile with ~128 KiB constant RAM (no 512 MiB cap).
    if (record.reconstructJson.find("\"ntfs_wof\":") != std::string::npos) {
        auto jsonU64 = [&](const char* key, uint64_t& outVal) -> bool {
            const std::string pat = std::string("\"") + key + "\":";
            const size_t at = record.reconstructJson.find(pat);
            if (at == std::string::npos) return false;
            outVal = std::strtoull(record.reconstructJson.c_str() + at + pat.size(), nullptr, 10);
            return true;
        };
        uint64_t algVal = 0, uncompSz = record.sizeBytes, compSz = 0;
        if (jsonU64("ntfs_wof", algVal) && algVal <= 3u) {
            jsonU64("uncompressedSize", uncompSz);
            jsonU64("compressedSize", compSz);
            const auto alg = static_cast<ntfs::WofAlgorithm>(algVal);
            const uint32_t chunkSz = ntfs::wofChunkSize(alg);
            const uint32_t ss = reader.getSectorSize() ? reader.getSectorSize() : 512u;

            RecordStreamCursor tableCur(reader, record, ss, result.zeroFilled);
            RecordStreamCursor dataCur(reader, record, ss, result.zeroFilled);
            const uint64_t streamBytes = compSz > 0
                ? std::min<uint64_t>(compSz, dataCur.totalSpan)
                : dataCur.totalSpan;
            if (chunkSz == 0 || uncompSz == 0 || uncompSz > (64ull << 30) || streamBytes == 0) {
                result.error = "NTFS WOF decompression failed";
                return result;
            }

            const uint64_t numChunks = (uncompSz + chunkSz - 1ull) / chunkSz;
            const bool wideOffsets = (uncompSz >= (4ull << 30));
            const size_t entryBytes = wideOffsets ? 8u : 4u;
            const uint64_t tableEntries = numChunks > 0 ? (numChunks - 1ull) : 0ull;
            if (tableEntries > UINT64_MAX / entryBytes) {
                result.error = "NTFS WOF decompression failed";
                return result;
            }
            const uint64_t tableBytes = tableEntries * entryBytes;
            if (tableBytes > streamBytes) {
                result.error = "NTFS WOF decompression failed";
                return result;
            }

            std::filesystem::create_directories(utf8Path(destDir));
            if (!applyUniquePath(result, destDir, record.name)) return result;
            std::ofstream outFile(utf8Path(result.destPath), std::ios::binary | std::ios::out | std::ios::trunc);
            if (!outFile.is_open()) {
                result.error = "Could not open destination file: " + result.destPath;
                return result;
            }

            constexpr size_t kTableWindowBytes = 65536u; // exact multiple of 4 and 8
            std::vector<uint8_t> tableWin(kTableWindowBytes);
            uint64_t tableWinStart = UINT64_MAX;
            size_t tableWinLen = 0;

            auto readTableEntry = [&](uint64_t idx, uint64_t& valOut) -> bool {
                const uint64_t off = idx * entryBytes;
                if (tableWinStart == UINT64_MAX || off < tableWinStart ||
                    off - tableWinStart + entryBytes > tableWinLen) {
                    const uint32_t want = static_cast<uint32_t>(
                        std::min<uint64_t>(kTableWindowBytes, tableBytes - off));
                    if (want < entryBytes || !tableCur.readAt(off, want, tableWin.data())) return false;
                    tableWinStart = off;
                    tableWinLen = want;
                }
                const uint8_t* p = tableWin.data() + static_cast<size_t>(off - tableWinStart);
                if (wideOffsets) {
                    uint64_t v = 0;
                    for (int b = 0; b < 8; ++b) v |= static_cast<uint64_t>(p[b]) << (8 * b);
                    valOut = v;
                } else {
                    valOut = static_cast<uint64_t>(p[0]) |
                             (static_cast<uint64_t>(p[1]) << 8) |
                             (static_cast<uint64_t>(p[2]) << 16) |
                             (static_cast<uint64_t>(p[3]) << 24);
                }
                return true;
            };

            std::vector<uint8_t> compChunk;
            std::vector<uint8_t> plainChunk(chunkSz);
            crypto::Md5 md5ctx;
            crypto::Sha256 sha256ctx;
            uint64_t bytesWritten = 0;
            uint64_t prevEnd = 0;
            bool decompFailed = false;
            bool writeFailed = false;
            bool cancelled = false;

            for (uint64_t c = 0; c < numChunks; ++c) {
                if (isRunning && !(*isRunning)) { cancelled = true; break; }
                uint64_t endOff = 0;
                if (c < tableEntries) {
                    if (!readTableEntry(c, endOff)) { decompFailed = true; break; }
                } else {
                    endOff = streamBytes - tableBytes;
                }
                if (endOff < prevEnd || endOff > streamBytes - tableBytes) {
                    decompFailed = true;
                    break;
                }
                const uint64_t cLen64 = endOff - prevEnd;
                const uint64_t dstOff = c * static_cast<uint64_t>(chunkSz);
                const size_t wantLen = static_cast<size_t>(
                    std::min<uint64_t>(chunkSz, uncompSz - dstOff));
                if (cLen64 == 0 || cLen64 > std::max<uint64_t>(static_cast<uint64_t>(chunkSz) * 2ull, 65536ull)) {
                    decompFailed = true;
                    break;
                }
                const uint32_t cLen = static_cast<uint32_t>(cLen64);
                compChunk.resize(cLen);
                if (!dataCur.readAt(tableBytes + prevEnd, cLen, compChunk.data())) {
                    decompFailed = true;
                    break;
                }

                if (cLen == wantLen) {
                    std::memcpy(plainChunk.data(), compChunk.data(), wantLen);
                } else if (alg == ntfs::WofAlgorithm::Xpress4K ||
                           alg == ntfs::WofAlgorithm::Xpress8K ||
                           alg == ntfs::WofAlgorithm::Xpress16K) {
                    if (!ntfs::xpressHuffmanDecompress(compChunk.data(), cLen, plainChunk.data(), wantLen)) {
                        decompFailed = true;
                        break;
                    }
                } else if (alg == ntfs::WofAlgorithm::Lzx) {
                    if (!ntfs::lzx32kDecompress(compChunk.data(), cLen, plainChunk.data(), wantLen)) {
                        decompFailed = true;
                        break;
                    }
                } else {
                    decompFailed = true;
                    break;
                }

                if (result.allZeros &&
                    std::any_of(plainChunk.data(), plainChunk.data() + wantLen,
                                [](uint8_t b) { return b != 0; })) {
                    result.allZeros = false;
                }
                outFile.write(reinterpret_cast<const char*>(plainChunk.data()),
                              static_cast<std::streamsize>(wantLen));
                if (!outFile.good()) { writeFailed = true; break; }
                md5ctx.update(plainChunk.data(), wantLen);
                sha256ctx.update(plainChunk.data(), wantLen);
                bytesWritten += wantLen;
                prevEnd = endOff;
                if (onProgress && (bytesWritten == uncompSz || (bytesWritten % (1u << 20) < wantLen))) {
                    onProgress(bytesWritten, uncompSz);
                }
            }

            outFile.flush();
            if (!outFile.good()) writeFailed = true;
            outFile.close();
            if (decompFailed) {
                std::error_code ec;
                std::filesystem::remove(utf8Path(result.destPath), ec);
                result.error = "NTFS WOF decompression failed";
                return result;
            }
            if (onProgress && !cancelled && !writeFailed) onProgress(bytesWritten, uncompSz);
            finishRecoverWrite(result, bytesWritten, md5ctx.finalHex(), record, cancelled,
                               writeFailed || outFile.fail(), sha256ctx.finalHex(), repairEnabled);
            return result;
        }
    }

    // Transparent streaming NTFS EFS recovery when a matching .PFX certificate is loaded.
    // Stream-decrypts AES-256-CBC in 64 KiB chunks directly to outFile (no 512 MiB cap).
    if (record.reconstructJson.find("\"ntfs_efs\":\"") != std::string::npos && ntfs::hasGlobalEfsPfx()) {
        const std::string pat = "\"ntfs_efs\":\"";
        const size_t hs = record.reconstructJson.find(pat);
        const size_t he = (hs != std::string::npos) ? record.reconstructJson.find('"', hs + pat.size()) : std::string::npos;
        if (hs != std::string::npos && he != std::string::npos) {
            const std::string hexStr = record.reconstructJson.substr(hs + pat.size(), he - hs - pat.size());
            std::vector<uint8_t> efsRaw;
            const bool hexOk = decodeHexString(hexStr, efsRaw);
            const auto efsMeta = hexOk ? ntfs::parseEfsMetadata(efsRaw.data(), efsRaw.size()) : ntfs::EfsMetadata{};
            std::vector<uint8_t> fek;
            struct KeyScrubber {
                std::vector<uint8_t>& buf;
                ~KeyScrubber() {
                    volatile uint8_t* p = buf.data();
                    for (size_t i = 0; i < buf.size(); ++i) p[i] = 0;
                }
            } fekScrub{fek};

            if (efsMeta.valid && ntfs::unwrapEfsFekWithGlobalPfx(efsMeta, fek) && fek.size() == 32u) {
                const uint32_t ss = reader.getSectorSize() ? reader.getSectorSize() : 512u;
                const uint64_t realSz = record.sizeBytes;
                const uint64_t alignedNeed = ((realSz + 15ull) / 16ull) * 16ull;
                RecordStreamCursor streamCur(reader, record, ss, result.zeroFilled);

                if (realSz == 0 || streamCur.totalSpan >= alignedNeed) {
                    std::filesystem::create_directories(utf8Path(destDir));
                    if (!applyUniquePath(result, destDir, record.name)) return result;
                    std::ofstream outFile(utf8Path(result.destPath), std::ios::binary | std::ios::out | std::ios::trunc);
                    if (!outFile.is_open()) {
                        result.error = "Could not open destination file: " + result.destPath;
                        return result;
                    }

                    constexpr uint64_t kEfsStreamChunk = 65536ull; // exact multiple of 512B and 16B
                    std::vector<uint8_t> cipherBuf(static_cast<size_t>(kEfsStreamChunk));
                    std::vector<uint8_t> plainBuf(static_cast<size_t>(kEfsStreamChunk));
                    KeyScrubber plainScrub{plainBuf};

                    crypto::Md5 md5ctx;
                    crypto::Sha256 sha256ctx;
                    uint64_t offset = 0;
                    uint64_t bytesWritten = 0;
                    bool decFailed = false;
                    bool writeFailed = false;
                    bool cancelled = false;

                    while (offset < alignedNeed) {
                        if (isRunning && !(*isRunning)) { cancelled = true; break; }
                        const uint32_t chunkLen = static_cast<uint32_t>(
                            std::min<uint64_t>(kEfsStreamChunk, alignedNeed - offset));
                        if (!streamCur.readAt(offset, chunkLen, cipherBuf.data())) {
                            decFailed = true;
                            break;
                        }
                        if (!ntfs::decryptEfsAes256Stream(fek.data(), offset,
                                                          cipherBuf.data(), plainBuf.data(), chunkLen)) {
                            decFailed = true;
                            break;
                        }
                        const uint64_t emitLen = (offset < realSz)
                            ? std::min<uint64_t>(chunkLen, realSz - offset) : 0ull;
                        if (emitLen > 0) {
                            if (result.allZeros &&
                                std::any_of(plainBuf.data(), plainBuf.data() + static_cast<size_t>(emitLen),
                                            [](uint8_t b) { return b != 0; })) {
                                result.allZeros = false;
                            }
                            outFile.write(reinterpret_cast<const char*>(plainBuf.data()),
                                          static_cast<std::streamsize>(emitLen));
                            if (!outFile.good()) { writeFailed = true; break; }
                            md5ctx.update(plainBuf.data(), static_cast<size_t>(emitLen));
                            sha256ctx.update(plainBuf.data(), static_cast<size_t>(emitLen));
                            bytesWritten += emitLen;
                        }
                        offset += chunkLen;
                        if (onProgress && (bytesWritten == realSz || (bytesWritten % (1u << 20) < chunkLen))) {
                            onProgress(bytesWritten, realSz);
                        }
                    }

                    outFile.flush();
                    if (!outFile.good()) writeFailed = true;
                    outFile.close();
                    if (!decFailed) {
                        if (onProgress && !cancelled && !writeFailed) onProgress(bytesWritten, realSz);
                        finishRecoverWrite(result, bytesWritten, md5ctx.finalHex(), record, cancelled,
                                           writeFailed || outFile.fail(), sha256ctx.finalHex(), repairEnabled);
                        return result;
                    }
                    std::error_code ec;
                    std::filesystem::remove(utf8Path(result.destPath), ec);
                }
            }
        }
    }

    // Transparent streaming NTFS Data Deduplication (.ccc chunk store / inline stream map) recovery.
    if (record.residentData.empty() &&
        (record.source == "ntfs_dedup" ||
         record.reconstructJson.find("\"ntfs_dedup\":") != std::string::npos)) {
        auto jsonU64 = [&](const char* key, uint64_t& outVal) -> bool {
            const std::string pat = std::string("\"") + key + "\":";
            const size_t at = record.reconstructJson.find(pat);
            if (at == std::string::npos) return false;
            outVal = std::strtoull(record.reconstructJson.c_str() + at + pat.size(), nullptr, 10);
            return true;
        };
        uint64_t containerId = 0, streamMapOff = 0, streamMapLen = 0, partOff = 0;
        jsonU64("containerId", containerId);
        jsonU64("streamMapOff", streamMapOff);
        jsonU64("streamMapLen", streamMapLen);
        jsonU64("partOff", partOff);

        std::vector<ntfs::DedupContainerSource> containers;
        if ((reader.isOpen() || reader.hasRaidBackend()) &&
            ntfs::collectNtfsDedupContainers(reader, partOff, containers)) {
            std::vector<ntfs::DedupChunkRef> chunks;
            const std::string inlineKey = "\"inlineHex\":\"";
            const size_t is = record.reconstructJson.find(inlineKey);
            const size_t ie = (is != std::string::npos)
                ? record.reconstructJson.find('"', is + inlineKey.size())
                : std::string::npos;
            if (is != std::string::npos && ie != std::string::npos) {
                std::vector<uint8_t> mapBytes;
                if (decodeHexString(record.reconstructJson.substr(is + inlineKey.size(), ie - is - inlineKey.size()),
                                    mapBytes)) {
                    ntfs::parseDedupStreamMap(mapBytes.data(), mapBytes.size(), chunks);
                }
            } else if (streamMapLen > 0 && streamMapLen <= (16u << 20)) {
                const ntfs::DedupContainerSource* mapCont = nullptr;
                for (const auto& c : containers) {
                    if (c.containerId == containerId && containerId != 0) { mapCont = &c; break; }
                }
                if (!mapCont && !containers.empty()) mapCont = &containers[0];
                if (mapCont) {
                    std::vector<uint8_t> rawMap(static_cast<size_t>(streamMapLen));
                    bool mapOk = false;
                    if (!mapCont->resident.empty()) {
                        if (streamMapOff <= mapCont->resident.size() &&
                            streamMapLen <= mapCont->resident.size() - streamMapOff) {
                            std::memcpy(rawMap.data(),
                                        mapCont->resident.data() + static_cast<size_t>(streamMapOff),
                                        static_cast<size_t>(streamMapLen));
                            mapOk = true;
                        }
                    } else if (!mapCont->runs.empty()) {
                        mapOk = ntfs::readBytesFromRuns(reader, mapCont->runs, streamMapOff,
                                                        static_cast<uint32_t>(streamMapLen), rawMap.data());
                    }
                    if (mapOk) {
                        if (rawMap.size() >= 24 &&
                            (std::memcmp(rawMap.data(), "CKHR", 4) == 0 ||
                             std::memcmp(rawMap.data(), "Ckhr", 4) == 0)) {
                            std::vector<uint8_t> decMap;
                            if (ntfs::decompressDedupChunk(rawMap.data(), rawMap.size(), 0, 0, decMap)) {
                                rawMap = std::move(decMap);
                            }
                        }
                        ntfs::parseDedupStreamMap(rawMap.data(), rawMap.size(), chunks);
                    }
                }
            }

            if (!chunks.empty()) {
                std::filesystem::create_directories(utf8Path(destDir));
                if (!applyUniquePath(result, destDir, record.name)) return result;
                std::ofstream outFile(utf8Path(result.destPath), std::ios::binary | std::ios::out | std::ios::trunc);
                if (!outFile.is_open()) {
                    result.error = "Could not open destination file: " + result.destPath;
                    return result;
                }

                crypto::Md5 md5ctx;
                crypto::Sha256 sha256ctx;
                uint64_t bytesWritten = 0;
                bool writeFailed = false;
                bool cancelled = false;
                const uint64_t targetSize = record.sizeBytes;

                const bool ok = ntfs::reconstructDedupFileStreaming(
                    reader, chunks, containers, targetSize,
                    [&](const uint8_t* data, size_t len) -> bool {
                        if (isRunning && !(*isRunning)) { cancelled = true; return false; }
                        if (result.allZeros &&
                            std::any_of(data, data + len, [](uint8_t b) { return b != 0; })) {
                            result.allZeros = false;
                        }
                        outFile.write(reinterpret_cast<const char*>(data),
                                      static_cast<std::streamsize>(len));
                        if (!outFile.good()) { writeFailed = true; return false; }
                        md5ctx.update(data, len);
                        sha256ctx.update(data, len);
                        bytesWritten += len;
                        if (onProgress) onProgress(bytesWritten, targetSize > 0 ? targetSize : bytesWritten);
                        return true;
                    });

                outFile.flush();
                if (!outFile.good()) writeFailed = true;
                outFile.close();
                if (!ok && !cancelled && !writeFailed) {
                    std::error_code ec;
                    std::filesystem::remove(utf8Path(result.destPath), ec);
                    result.error = "NTFS Dedup chunk reconstruction failed";
                    return result;
                }
                finishRecoverWrite(result, bytesWritten, md5ctx.finalHex(), record, cancelled,
                                   writeFailed || outFile.fail(), sha256ctx.finalHex(), repairEnabled);
                return result;
            }
        }
        result.error = "NTFS Dedup chunk store or stream map not found";
        return result;
    }

    if (!record.residentData.empty()) {
        std::filesystem::create_directories(utf8Path(destDir));
        if (!applyUniquePath(result, destDir, record.name)) return result;
        std::ofstream outFile(utf8Path(result.destPath), std::ios::binary | std::ios::out | std::ios::trunc);
        if (!outFile.is_open()) {
            result.error = "Could not open destination file: " + result.destPath;
            return result;
        }
        uint64_t n = record.residentData.size();
        if (record.sizeBytes > 0) n = std::min(n, record.sizeBytes);
        if (std::any_of(record.residentData.begin(), record.residentData.end(),
                        [](uint8_t b) { return b != 0; }))
            result.allZeros = false;
        outFile.write(reinterpret_cast<const char*>(record.residentData.data()),
                      static_cast<std::streamsize>(n));
        crypto::Md5 md5ctx;
        crypto::Sha256 sha256ctx;
        md5ctx.update(record.residentData.data(), static_cast<size_t>(n));
        sha256ctx.update(record.residentData.data(), static_cast<size_t>(n));
        outFile.flush();
        const bool writeFailed = !outFile.good();
        outFile.close();
        if (writeFailed || outFile.fail()) {
            result.success = false;
            result.error = "destination write failed";
            return result;
        }
        result.success = true;
        result.bytesRecovered = n;
        result.md5Hash = md5ctx.finalHex();
        result.sha256Hash = sha256ctx.finalHex();
        if (onProgress) onProgress(n, n);
        applyPostRecoveryValidation(result, record, repairEnabled);
        return result;
    }

    if (!reader.isOpen() && !reader.hasRaidBackend()) {
        result.error = "Disk is not open";
        return result;
    }

    if (record.runs.empty()) {
        if (record.source == "carver" || record.source == "carver_bgc" || record.source.empty()) {
            return recoverCarvedFile(reader, record, destDir, onProgress, isRunning, repairEnabled);
        }
        result.error = "no data runs; resident content not extracted";
        return result;
    }

    std::filesystem::create_directories(utf8Path(destDir));

    if (!applyUniquePath(result, destDir, record.name)) return result;

    std::ofstream outFile(utf8Path(result.destPath), std::ios::binary | std::ios::out | std::ios::trunc);
    if (!outFile.is_open()) {
        result.error = "Could not open destination file: " + result.destPath;
        return result;
    }

    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;

    uint64_t totalBytes = evidenceClampedSize(record, sectorSize);
    uint64_t bytesWritten = 0;

    // Read buffer — 1MB at a time
    const uint32_t readChunk = 1024 * 1024;
    auto poolBuf = MemoryPool::getInstance().acquireBuffer(readChunk);

    crypto::Md5 md5ctx;
    crypto::Sha256 sha256ctx;

    // CA-005 fix: LZNT1-compressed $DATA must be inflated before writing.
    // NTFS compresses each compression unit (16 clusters = 64 KiB at 4 KiB
    // clusters) INDEPENDENTLY: a unit is stored as one LZNT1 stream in fewer
    // clusters, written raw when compression does not pay, or left sparse for
    // all-zero data. Concatenating runs and inflating once truncates at the
    // first unit's zero padding — each run is decoded separately here.
    if (record.compressed) {
        const uint64_t cuBytes = (record.compressionUnitBytes >= 4096 && record.compressionUnitBytes <= (16u << 20))
            ? static_cast<uint64_t>(record.compressionUnitBytes)
            : 65536ull;
        uint64_t bytesWritten = 0;
        std::vector<char> zeros(static_cast<size_t>(std::min<uint64_t>(cuBytes, 1u << 20)), 0);

        auto writeZeros = [&](uint64_t count) -> bool {
            while (count > 0) {
                uint32_t n = static_cast<uint32_t>(std::min<uint64_t>(count, zeros.size()));
                outFile.write(zeros.data(), n);
                if (!outFile.good()) {
                    outFile.close();
                    result.error = "Write failed (disk full or I/O error)";
                    result.success = false;
                    return false;
                }
                md5ctx.update(reinterpret_cast<const uint8_t*>(zeros.data()), n);
                sha256ctx.update(reinterpret_cast<const uint8_t*>(zeros.data()), n);
                bytesWritten += n;
                count -= n;
                if (onProgress) onProgress(bytesWritten, totalBytes);
            }
            return true;
        };

        // Slice NTFS runs into exact cuBytes compression-unit windows.
        // In NTFS, a compressed unit consists of 1..N allocated runs totaling
        // < cuBytes followed by a sparse padding run filling the remainder of
        // the cuBytes window; raw units occupy full cuBytes allocated; sparse
        // units are entirely sparse.
        struct Seg { bool sparse; uint64_t diskOff; uint64_t len; };
        std::vector<Seg> unitSegs;
        uint64_t unitVirtBytes = 0;

        auto flushUnit = [&]() -> bool {
            if (unitSegs.empty() || bytesWritten >= totalBytes) {
                unitSegs.clear();
                unitVirtBytes = 0;
                return true;
            }
            uint64_t allocBytes = 0;
            uint64_t sparseBytes = 0;
            for (const auto& s : unitSegs) {
                if (s.sparse) sparseBytes += s.len;
                else allocBytes += s.len;
            }
            const uint64_t wantOut = std::min<uint64_t>(unitVirtBytes, totalBytes - bytesWritten);

            if (allocBytes == 0) {
                // Entire CU is sparse zeros.
                unitSegs.clear();
                unitVirtBytes = 0;
                return writeZeros(wantOut);
            }

            if (sparseBytes == 0 && allocBytes >= cuBytes) {
                // Full uncompressed CU: copy raw bytes from disk.
                for (const auto& s : unitSegs) {
                    uint64_t got = 0;
                    while (got < s.len && bytesWritten < totalBytes) {
                        if (isRunning && !(*isRunning)) break;
                        const uint32_t want = static_cast<uint32_t>(
                            std::min<uint64_t>(s.len - got, readChunk));
                        auto res = reader.readBytes(s.diskOff + got, want, poolBuf->data());
                        if (!res.success || res.bytesRead == 0) {
                            result.zeroFilled = true;
                            if (!writeZeros(std::min<uint64_t>(want, totalBytes - bytesWritten))) return false;
                            got += want;
                            continue;
                        }
                        if (res.paddedZeros) result.zeroFilled = true;
                        const uint32_t writeSize = static_cast<uint32_t>(
                            std::min<uint64_t>(res.bytesRead, totalBytes - bytesWritten));
                        if (result.allZeros &&
                            std::any_of(poolBuf->data(), poolBuf->data() + writeSize,
                                        [](uint8_t b) { return b != 0; }))
                            result.allZeros = false;
                        outFile.write(reinterpret_cast<const char*>(poolBuf->data()), writeSize);
                        if (!outFile.good()) {
                            outFile.close();
                            result.error = "Write failed (disk full or I/O error)";
                            result.success = false;
                            return false;
                        }
                        md5ctx.update(poolBuf->data(), writeSize);
                        sha256ctx.update(poolBuf->data(), writeSize);
                        bytesWritten += writeSize;
                        got += res.bytesRead;
                        if (onProgress) onProgress(bytesWritten, totalBytes);
                    }
                }
                unitSegs.clear();
                unitVirtBytes = 0;
                return true;
            }

            // Compressed unit (allocated < cuBytes, optionally fragmented across
            // multiple runs and followed by sparse padding to cuBytes).
            std::vector<uint8_t> compressed(static_cast<size_t>(allocBytes));
            size_t compPos = 0;
            bool readOk = true;
            for (const auto& s : unitSegs) {
                if (s.sparse) continue;
                auto res = reader.readBytes(s.diskOff, static_cast<uint32_t>(s.len), compressed.data() + compPos);
                if (!res.success || res.bytesRead < s.len || res.paddedZeros) {
                    readOk = false;
                    break;
                }
                compPos += static_cast<size_t>(s.len);
            }
            const bool hasTrailingSparse = (sparseBytes > 0);
            unitSegs.clear();
            unitVirtBytes = 0;

            if (!readOk) {
                result.zeroFilled = true;
                return writeZeros(wantOut);
            }

            const uint64_t targetOut = std::min<uint64_t>(cuBytes, totalBytes - bytesWritten);
            std::vector<uint8_t> inflated(static_cast<size_t>(std::max<uint64_t>(targetOut, 4096ull)));
            int outLen = ntfs::lznt1Decompress(compressed.data(), compressed.size(),
                                               inflated.data(), inflated.size());
            if (outLen < 0) {
                // Partial EOF tail without sparse padding may be stored raw.
                if (!hasTrailingSparse && allocBytes >= targetOut) {
                    const uint64_t writeLen = targetOut;
                    if (result.allZeros &&
                        std::any_of(compressed.begin(), compressed.begin() + static_cast<size_t>(writeLen),
                                    [](uint8_t b) { return b != 0; }))
                        result.allZeros = false;
                    outFile.write(reinterpret_cast<const char*>(compressed.data()),
                                  static_cast<std::streamsize>(writeLen));
                    if (!outFile.good()) {
                        outFile.close();
                        result.error = "Write failed (disk full or I/O error)";
                        result.success = false;
                        return false;
                    }
                    md5ctx.update(compressed.data(), static_cast<size_t>(writeLen));
                    sha256ctx.update(compressed.data(), static_cast<size_t>(writeLen));
                    bytesWritten += writeLen;
                    if (onProgress) onProgress(bytesWritten, totalBytes);
                    return true;
                }
                outFile.close();
                result.error = "NTFS LZNT1 decompression failed";
                result.success = false;
                return false;
            }

            const uint64_t writeLen = std::min<uint64_t>(targetOut, static_cast<uint64_t>(outLen));
            if (writeLen > 0) {
                if (result.allZeros &&
                    std::any_of(inflated.begin(), inflated.begin() + static_cast<size_t>(writeLen),
                                [](uint8_t b) { return b != 0; }))
                    result.allZeros = false;
                outFile.write(reinterpret_cast<const char*>(inflated.data()),
                              static_cast<std::streamsize>(writeLen));
                if (!outFile.good()) {
                    outFile.close();
                    result.error = "Write failed (disk full or I/O error)";
                    result.success = false;
                    return false;
                }
                md5ctx.update(inflated.data(), static_cast<size_t>(writeLen));
                sha256ctx.update(inflated.data(), static_cast<size_t>(writeLen));
                bytesWritten += writeLen;
                if (onProgress) onProgress(bytesWritten, totalBytes);
            }
            if (writeLen < targetOut && hasTrailingSparse) {
                // Pad remainder of CU if stream terminated early before CU boundary.
                if (!writeZeros(targetOut - writeLen)) return false;
            }
            return true;
        };

        for (const auto& run : record.runs) {
            if (isRunning && !(*isRunning)) break;
            if (bytesWritten >= totalBytes) break;
            const bool isSparse = (run.startSector == UINT64_MAX);
            uint64_t rem = dataRunPayloadBytes(run, sectorSize, 0);
            uint64_t diskOff = isSparse ? 0 : run.startSector * sectorSize;
            while (rem > 0 && bytesWritten < totalBytes) {
                if (isRunning && !(*isRunning)) break;
                const uint64_t spaceInUnit = cuBytes - unitVirtBytes;
                const uint64_t take = std::min<uint64_t>(rem, spaceInUnit);
                unitSegs.push_back({isSparse, diskOff, take});
                unitVirtBytes += take;
                rem -= take;
                if (!isSparse) diskOff += take;
                if (unitVirtBytes == cuBytes) {
                    if (!flushUnit()) return result;
                }
            }
        }
        if (!unitSegs.empty() && bytesWritten < totalBytes && !(isRunning && !(*isRunning))) {
            if (!flushUnit()) return result;
        }
        outFile.flush();
        const bool writeFailed = !outFile.good();
        outFile.close();
        finishRecoverWrite(result, bytesWritten, md5ctx.finalHex(), record,
                           isRunning && !(*isRunning), writeFailed || outFile.fail(),
                           sha256ctx.finalHex(), repairEnabled);
        return result;
    }

    // Walk through each data run and read the clusters
    bool firstRun = true;
    for (const auto& run : record.runs) {
        if (isRunning && !(*isRunning)) break;
        if (bytesWritten >= totalBytes) break;

        // BGC/carve records: the file truly starts startByteOffset bytes into
        // the first run — skip them or the stitched file that validated at
        // scan time recovers with sector-floor garbage in front.
        // For Btrfs compressed extents, run.byteOffset is `dataOff` inside the
        // DECOMPRESSED buffer (NOT a physical skip on the compressed stream!).
        uint64_t runOffsetBytes = run.startSector * sectorSize;
        uint64_t skip = 0;
        if (run.startSector != UINT64_MAX && run.btrfsCompression == 0) {
            const uint64_t phys = run.sectorCount * static_cast<uint64_t>(sectorSize);
            const uint64_t requestedSkip = run.byteOffset > 0
                ? run.byteOffset
                : (firstRun ? record.startByteOffset : 0);
            skip = std::min<uint64_t>(requestedSkip, phys);
        }
        uint64_t runSizeBytes = dataRunPayloadBytes(run, sectorSize, skip);
        runOffsetBytes += skip;
        firstRun = false;
        uint64_t runBytesRead = 0;

        // Sparse run sentinel (set by the NTFS parser for runs with no
        // physical clusters). NTFS sparse files and compressed-unit gaps read
        // as zeros, so emit zeros for the whole run without touching the disk.
        if (run.startSector == UINT64_MAX) {
            uint64_t runSizeBytes = dataRunPayloadBytes(run, sectorSize, 0);
            uint64_t toZero = std::min(runSizeBytes, totalBytes - bytesWritten);
            uint64_t zeroed = 0;
            const uint32_t zeroChunk = readChunk;
            std::vector<char> zeros(zeroChunk, 0);
            while (zeroed < toZero) {
                if (isRunning && !(*isRunning)) break;
                uint32_t n = (uint32_t)std::min((uint64_t)zeroChunk, toZero - zeroed);
                outFile.write(zeros.data(), n);
                if (!outFile.good()) {
                    outFile.close();
                    result.error = "Write failed (disk full or I/O error)";
                    result.success = false;
                    return result;
                }
                md5ctx.update(reinterpret_cast<const uint8_t*>(zeros.data()), n);
                sha256ctx.update(reinterpret_cast<const uint8_t*>(zeros.data()), n);
                zeroed += n;
                bytesWritten += n;
                if (onProgress) onProgress(bytesWritten, totalBytes);
            }
            continue;
        }

        // APFS FileVault2 encrypted extent: AES-XTS-128, tweak of the
        // first 512-byte unit is the record's crypto_id, incremented
        // per unit. The key is the VEK installed on the reader at unlock;
        // without it the ciphertext would be garbage, so emit zeros — a
        // partial file beats a lying one.
        if (run.apfsCryptoId != 0) {
            const uint64_t fullSpan = run.sectorCount * static_cast<uint64_t>(sectorSize);
            const uint64_t physBytes = fullSpan > skip ? fullSpan - skip : 0;
            const uint64_t logicalCap = std::min<uint64_t>(runSizeBytes, totalBytes - bytesWritten);
            const uint8_t* vek = reader.apfsVek();
            uint64_t uno = run.apfsCryptoId + (skip / 512);
            constexpr uint32_t kApfsChunkBytes = 1u << 20; // 1 MiB, multiple of 512 and 4096
            std::vector<uint8_t> chunkBuf;
            uint64_t donePhys = 0;
            uint64_t doneLogical = 0;
            while (doneLogical < logicalCap && donePhys < physBytes) {
                const uint32_t readLen = static_cast<uint32_t>(
                    std::min<uint64_t>(kApfsChunkBytes, physBytes - donePhys));
                chunkBuf.resize(readLen);
                resilientRead(reader, runOffsetBytes + donePhys, readLen,
                              chunkBuf.data(), sectorSize, result.zeroFilled);
                if (vek && (skip % 512) == 0) {
                    for (size_t k = 0; k + 512 <= chunkBuf.size(); k += 512, ++uno) {
                        uint8_t tweak[16] = {};
                        for (int i = 0; i < 8; ++i) tweak[i] = static_cast<uint8_t>(uno >> (8 * i));
                        crypto::xtsAes128Crypt(vek, tweak, chunkBuf.data() + k, chunkBuf.data() + k, 512, false);
                    }
                } else {
                    std::fill(chunkBuf.begin(), chunkBuf.end(), uint8_t{0});
                    result.zeroFilled = true;
                }
                const size_t emit = static_cast<size_t>(std::min<uint64_t>(logicalCap - doneLogical, chunkBuf.size()));
                const uint8_t* emitBase = chunkBuf.data();
                if (result.allZeros &&
                    std::any_of(emitBase, emitBase + emit, [](uint8_t b) { return b != 0; }))
                    result.allZeros = false;
                outFile.write(reinterpret_cast<const char*>(emitBase),
                              static_cast<std::streamsize>(emit));
                if (!outFile.good()) break;
                md5ctx.update(emitBase, emit);
                sha256ctx.update(emitBase, emit);
                bytesWritten += emit;
                runBytesRead += emit;
                doneLogical += emit;
                donePhys += readLen;
                if (onProgress) onProgress(bytesWritten, totalBytes);
            }
            if (!outFile.good()) break;
            continue;
        }

        // ZFS block (any codec): the whole on-disk span must be read
        // in ONE request — on raidz volumes the stripe geometry of a read
        // is derived from its length, so a totalBytes-truncated partial
        // read would reconstruct the wrong columns. Inflate compressed
        // blocks, pass uncompressed ones through, then clamp the WRITE to
        // the file's logical size. One blkptr is at most the pool's
        // recordsize (<= 16 MiB), so the single allocation stays bounded.
        if (run.zfsCodec != 0 || run.btrfsCompression != 0) {
            const uint64_t physBytes = run.sectorCount * static_cast<uint64_t>(sectorSize);
            // compressed blocks decompress BEYOND their on-disk span, so the
            // logical size comes straight from the run, not payloadBytes.
            const uint64_t logicalSize = run.byteCount > 0 ? run.byteCount : runSizeBytes;
            const uint64_t logicalCap = std::min<uint64_t>(logicalSize, totalBytes - bytesWritten);
            const uint64_t btrfsSkip = (run.btrfsCompression != 0) ? run.byteOffset : 0ull;
            if (btrfsSkip > (64ull << 20) || logicalSize > (64ull << 20) ||
                btrfsSkip + logicalSize > (64ull << 20) ||
                physBytes > (64ull << 20) || physBytes > UINT32_MAX) {
                break;
            }
            std::vector<uint8_t> phys(static_cast<size_t>(physBytes));
            resilientRead(reader, runOffsetBytes, static_cast<uint32_t>(physBytes),
                          phys.data(), sectorSize, result.zeroFilled);
            std::vector<uint8_t> logical;
            size_t sliceOff = 0;
            if (run.btrfsCompression != 0) {
                const uint64_t needInflate = btrfsSkip + logicalSize;
                if (!inflateBtrfsExtentPrefix(run.btrfsCompression, phys.data(), phys.size(),
                                              needInflate, logical) ||
                    logical.size() < needInflate) {
                    logical.assign(static_cast<size_t>(logicalSize), 0);
                    sliceOff = 0;
                    result.zeroFilled = true;
                } else {
                    sliceOff = static_cast<size_t>(btrfsSkip);
                }
            } else if (run.zfsCodec != zfs::kCompOff && run.zfsCodec != zfs::kCompOn) {
                if (!zfs::zfsInflateBlock(run.zfsCodec, phys.data(), phys.size(), logical,
                                          static_cast<size_t>(logicalSize))) {
                    // inflation failed: emit zeros for the logical span rather
                    // than corrupt bytes — a partial file beats a lying one.
                    logical.assign(static_cast<size_t>(logicalSize), 0);
                    result.zeroFilled = true;
                }
            } else {
                // uncompressed zfs block: physical image IS the logical bytes
                logical.assign(phys.begin(), phys.begin() + static_cast<size_t>(
                    std::min<uint64_t>(logicalSize, phys.size())));
                if (logical.size() < logicalSize)
                    logical.resize(static_cast<size_t>(logicalSize), 0);
            }
            const size_t availSlice = logical.size() > sliceOff ? logical.size() - sliceOff : 0u;
            const size_t emit = static_cast<size_t>(std::min<uint64_t>(logicalCap, availSlice));
            const uint8_t* emitPtr = logical.data() + sliceOff;
            if (result.allZeros &&
                std::any_of(emitPtr, emitPtr + emit,
                            [](uint8_t b) { return b != 0; }))
                result.allZeros = false;
            outFile.write(reinterpret_cast<const char*>(emitPtr),
                          static_cast<std::streamsize>(emit));
            if (!outFile.good()) break;
            md5ctx.update(emitPtr, emit);
            sha256ctx.update(emitPtr, emit);
            bytesWritten += emit;
            runBytesRead += emit;
            if (onProgress) onProgress(bytesWritten, totalBytes);
            continue;
        }

        while (runBytesRead < runSizeBytes && bytesWritten < totalBytes) {
            if (isRunning && !(*isRunning)) break;

            const uint64_t remainRun = runSizeBytes - runBytesRead;
            const uint64_t remainFile = totalBytes - bytesWritten;
            const uint32_t toRead = static_cast<uint32_t>(
                std::min<uint64_t>(readChunk, std::min<uint64_t>(remainRun, remainFile)));

            resilientRead(reader, runOffsetBytes + runBytesRead, toRead,
                          poolBuf->data(), sectorSize, result.zeroFilled);

            uint32_t writeSize = toRead;
            if (result.allZeros &&
                std::any_of(poolBuf->data(), poolBuf->data() + writeSize,
                            [](uint8_t b) { return b != 0; }))
                result.allZeros = false;
            outFile.write(reinterpret_cast<const char*>(poolBuf->data()), writeSize);
            if (!outFile.good()) break;
            md5ctx.update(poolBuf->data(), writeSize);
            sha256ctx.update(poolBuf->data(), writeSize);
            
            bytesWritten += writeSize;
            runBytesRead += writeSize;

            if (onProgress) onProgress(bytesWritten, totalBytes);
        }
        if (!outFile.good()) break;
    }

    outFile.flush();
    const bool writeFailed = !outFile.good();
    outFile.close();
    finishRecoverWrite(result, bytesWritten, md5ctx.finalHex(), record,
                       isRunning && !(*isRunning), writeFailed || outFile.fail(),
                       sha256ctx.finalHex(), repairEnabled);
    return result;
}

RecoveryResult RecoveryEngine::recoverCarvedFile(DiskReader& reader, const FileRecord& record,
                                                  const std::string& destDir, RecoveryEngine::ProgressCallback onProgress,
                                                  std::atomic<bool>* isRunning, bool repairEnabled) {
    RecoveryResult result;
    result.success = false;
    result.bytesRecovered = 0;

    if (!destReady(result, destDir)) return result;

    if (!reader.isOpen() && !reader.hasRaidBackend()) {
        result.error = "Disk is not open";
        return result;
    }

    if (isDiscoveryOnlySource(record.source)) {
        result.error = "discovery-only record; no recoverable data";
        return result;
    }

    std::filesystem::create_directories(utf8Path(destDir));

    if (!applyUniquePath(result, destDir, record.name)) return result;

    std::ofstream outFile(utf8Path(result.destPath), std::ios::binary | std::ios::out | std::ios::trunc);
    if (!outFile.is_open()) {
        result.error = "Could not open destination file: " + result.destPath;
        return result;
    }

    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;

    // CA-005: the record start is byte-exact (startByteOffset inside the
    // start sector). Reading from the sector floor shifted every unaligned
    // carve by up to 511 bytes and truncated its tail.
    uint64_t startOffset = record.startSector * sectorSize + record.startByteOffset;
    // CA-031: carved records carry attacker-controlled sizeBytes too — clamp
    // to what the medium can back (bytes from startOffset to disk end) under
    // the hard sanity ceiling instead of reading a claimed 2^40.
    const uint64_t diskSize = reader.getDiskSize();
    const uint64_t mediumCap =
        diskSize > startOffset ? diskSize - startOffset : 0;
    uint64_t totalBytes = std::min<uint64_t>(record.sizeBytes,
                                             std::min<uint64_t>(kMaxRecoveryClaimBytes, mediumCap));
    uint64_t bytesWritten = 0;

    const uint32_t readChunk = 1024 * 1024;
    auto poolBuf = MemoryPool::getInstance().acquireBuffer(readChunk);

    crypto::Md5 md5ctx;
    crypto::Sha256 sha256ctx;

    while (bytesWritten < totalBytes) {
        if (isRunning && !(*isRunning)) break;

        const uint32_t toRead = (uint32_t)std::min((uint64_t)readChunk, totalBytes - bytesWritten);

        // readBytes handles mid-sector alignment internally; bisect failures
        // down to single sectors so one bad sector loses a sector only.
        resilientRead(reader, startOffset + bytesWritten, toRead, poolBuf->data(),
                      sectorSize, result.zeroFilled);

        uint32_t writeSize = (uint32_t)std::min((uint64_t)toRead, totalBytes - bytesWritten);
        if (result.allZeros &&
            std::any_of(poolBuf->data(), poolBuf->data() + writeSize,
                        [](uint8_t b) { return b != 0; }))
            result.allZeros = false;
        outFile.write(reinterpret_cast<const char*>(poolBuf->data()), writeSize);
        if (!outFile.good()) break;
        md5ctx.update(poolBuf->data(), writeSize);
        sha256ctx.update(poolBuf->data(), writeSize);

        bytesWritten += writeSize;
        if (onProgress) onProgress(bytesWritten, totalBytes);
    }

    outFile.flush();
    const bool writeFailed = !outFile.good();
    outFile.close();
    finishRecoverWrite(result, bytesWritten, md5ctx.finalHex(), record,
                       isRunning && !(*isRunning), writeFailed || outFile.fail(),
                       sha256ctx.finalHex(), repairEnabled);
    return result;
}

BatchRecoverySummary RecoveryEngine::recoverFilesBatch(DiskReader& reader,
                                                       const std::vector<FileRecord>& records,
                                                       const std::string& destDir,
                                                       ProgressCallback onProgress,
                                                       std::atomic<bool>* isRunning, bool repairEnabled) {
    BatchRecoverySummary summary;
    summary.results.reserve(records.size());
    for (const auto& record : records) {
        if (isRunning && !(*isRunning)) break;
        RecoveryResult one = recoverFile(reader, record, destDir, onProgress, isRunning, repairEnabled);
        summary.results.push_back(one);
        if (one.success) ++summary.succeeded;
        else ++summary.failed;
    }
    return summary;
}

} // namespace byteback
