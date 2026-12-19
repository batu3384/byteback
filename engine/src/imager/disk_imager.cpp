#include "byteback_imager.h"
#include "byteback_memory.h"
#include "crypto/byteback_md5.h"
#include "crypto/byteback_sha256.h"
#include "fs/virtual_raid.h"
#include "io/volume_mapper_win.h"
#include "recovery/path_util.h"
#include <algorithm>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winioctl.h>
#endif

namespace byteback {

namespace {

// ---------------------------------------------------------------------------
// B2: RAW imaging resume. Data goes to `<dest>.part` with a sidecar
// `<dest>.part.json` recording the resume point. Cancel/abort KEEPS both (the
// sidecar is the resume point); success renames .part over the destination
// and removes the sidecar.
//
// EWF stays abort-only by design: appending mid-stream would invalidate the
// chunk tables/digest layout that follows the resume point (see
// EwfWriter::abort()). A cancelled EWF acquisition keeps its readable but
// unverified partial image; a restart starts from zero.
// ---------------------------------------------------------------------------

constexpr char kSidecarFormat[] = "raw";
constexpr uint32_t kMd5StateVersion = 1;

std::string b64Encode(const uint8_t* data, size_t len) {
    static const char* TBL = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((len + 2) / 3) * 4);
    size_t i = 0;
    for (; i + 3 <= len; i += 3) {
        const uint32_t v = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
        out.push_back(TBL[(v >> 18) & 63]);
        out.push_back(TBL[(v >> 12) & 63]);
        out.push_back(TBL[(v >> 6) & 63]);
        out.push_back(TBL[v & 63]);
    }
    if (i + 1 == len) {
        const uint32_t v = data[i] << 16;
        out.push_back(TBL[(v >> 18) & 63]);
        out.push_back(TBL[(v >> 12) & 63]);
        out.push_back('=');
        out.push_back('=');
    } else if (i + 2 == len) {
        const uint32_t v = (data[i] << 16) | (data[i + 1] << 8);
        out.push_back(TBL[(v >> 18) & 63]);
        out.push_back(TBL[(v >> 12) & 63]);
        out.push_back(TBL[(v >> 6) & 63]);
        out.push_back('=');
    }
    return out;
}

bool b64Decode(const std::string& in, std::vector<uint8_t>& out) {
    auto val = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };
    out.clear();
    if (in.size() % 4 != 0) return false;
    uint32_t acc = 0;
    int bits = 0;
    for (char c : in) {
        if (c == '=') break;
        const int v = val(c);
        if (v < 0) return false;
        acc = (acc << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((acc >> bits) & 0xFF));
        }
    }
    return true;
}

// Fieldwise Md5State serialization (92 bytes, little-endian): state[4], count,
// buffer[64], bufLen. The version lives in the sidecar JSON, not the blob.
void serializeMd5State(const crypto::Md5State& s, uint8_t out[16 + 8 + 64 + 4]) {
    size_t o = 0;
    for (int i = 0; i < 4; ++i) {
        for (int b = 0; b < 4; ++b) out[o++] = static_cast<uint8_t>(s.state[i] >> (8 * b));
    }
    for (int b = 0; b < 8; ++b) out[o++] = static_cast<uint8_t>(s.count >> (8 * b));
    std::memcpy(out + o, s.buffer, 64);
    o += 64;
    for (int b = 0; b < 4; ++b) out[o++] = static_cast<uint8_t>(s.bufLen >> (8 * b));
}

bool deserializeMd5State(const uint8_t* in, size_t len, crypto::Md5State& s) {
    if (len != 16 + 8 + 64 + 4) return false;
    size_t o = 0;
    for (int i = 0; i < 4; ++i) {
        uint32_t v = 0;
        for (int b = 0; b < 4; ++b) v |= static_cast<uint32_t>(in[o++]) << (8 * b);
        s.state[i] = v;
    }
    uint64_t count = 0;
    for (int b = 0; b < 8; ++b) count |= static_cast<uint64_t>(in[o++]) << (8 * b);
    s.count = count;
    std::memcpy(s.buffer, in + o, 64);
    o += 64;
    uint32_t bufLen = 0;
    for (int b = 0; b < 4; ++b) bufLen |= static_cast<uint32_t>(in[o++]) << (8 * b);
    s.bufLen = bufLen;
    return true;
}

// Minimal flat-JSON field extraction for the sidecar we wrote ourselves.
bool jsonFindString(const std::string& json, const char* key, std::string& out) {
    const std::string needle = "\"" + std::string(key) + "\"";
    size_t p = json.find(needle);
    if (p == std::string::npos) return false;
    p = json.find('"', p + needle.size());
    if (p == std::string::npos) return false;
    ++p;
    out.clear();
    while (p < json.size() && json[p] != '"') {
        if (json[p] == '\\' && p + 1 < json.size()) {
            const char esc = json[++p];
            if (esc == '\\' || esc == '"') out.push_back(esc);
            else if (esc == 'n') out.push_back('\n');
            else if (esc == 'r') out.push_back('\r');
            else if (esc == 't') out.push_back('\t');
            else out.push_back(esc);
        } else {
            out.push_back(json[p]);
        }
        ++p;
    }
    return p < json.size() && json[p] == '"';
}

bool jsonFindU64(const std::string& json, const char* key, uint64_t& out) {
    const std::string needle = "\"" + std::string(key) + "\"";
    size_t p = json.find(needle);
    if (p == std::string::npos) return false;
    p = json.find_first_of("0123456789", p + needle.size());
    if (p == std::string::npos) return false;
    // A sign between the ':' and the digits means this is not the plain
    // unsigned count we write ("doneBytes": -512 must not parse as 512).
    size_t s = p;
    while (s > 0 && (json[s - 1] == ' ' || json[s - 1] == '\t')) --s;
    if (s > 0 && (json[s - 1] == '-' || json[s - 1] == '+')) return false;
    errno = 0;
    out = std::strtoull(json.c_str() + p, nullptr, 10);
    return errno != ERANGE; // overflowed garbage is not a resume point
}

// D1: merge overlapping/adjacent failed-sector runs for the error section.
std::vector<std::pair<uint64_t, uint64_t>> mergeSectorRuns(std::vector<std::pair<uint64_t, uint64_t>> runs) {
    std::sort(runs.begin(), runs.end());
    std::vector<std::pair<uint64_t, uint64_t>> merged;
    for (const auto& r : runs) {
        if (r.second == 0) continue;
        if (!merged.empty() && r.first <= merged.back().first + merged.back().second) {
            uint64_t end = merged.back().first + merged.back().second;
            end = std::max<uint64_t>(end, r.first + r.second);
            merged.back().second = end - merged.back().first;
        } else {
            merged.push_back(r);
        }
    }
    return merged;
}

} // namespace

DiskImager::DiskImager() : isRunning_(false) {}

DiskImager::~DiskImager() {
    stopImaging();
}

void DiskImager::startImaging(int driveIndex, const std::string& destPath, ProgressCallback onProgress,
                              ImageFormat format, const EwfOptions& ewfOpts, const std::string& volumePath) {
    stopImaging();
    isRunning_ = true;
    lastImageMd5_.clear();
    lastImageSha256_.clear();
    lastRunStopped_.store(false);
    imagingThread_ = std::thread(&DiskImager::imagingWorker, this, driveIndex, destPath, onProgress, format, ewfOpts,
                                 volumePath);
}

void DiskImager::startImagingFromReader(DiskReader& reader, const std::string& destPath,
                                        ProgressCallback onProgress, ImageFormat format,
                                        const EwfOptions& ewfOpts) {
    stopImaging();
    isRunning_ = true;
    lastImageMd5_.clear();
    lastImageSha256_.clear();
    lastRunStopped_.store(false);
    // Lifetime contract: `reader` is captured by reference and MUST outlive
    // the imaging thread (until stopImaging() joins it or the run completes).
    // Production uses this for assembled RAID (ImagerContext::raidReader);
    // PhysicalDrive/volume still go through imagingWorker.
    imagingThread_ = std::thread([this, &reader, destPath, onProgress, format, ewfOpts]() {
        imagingRun(reader, destPath, onProgress, format, ewfOpts);
    });
}

void DiskImager::requestStop() {
    isRunning_ = false;
}

void DiskImager::stopImaging() {
    requestStop();
    if (imagingThread_.get_id() == std::this_thread::get_id()) {
        // Self-stop from a progress callback: joining here would deadlock, so
        // the thread is parked joinable on the member and finishes the current
        // chunk on its own. A later foreign stopImaging()/startImaging*/
        // destructor joins it first, so a restarted acquisition can never
        // overlap the cancelled one on the same destination. Caveat: the
        // DiskImager and any captured reader must still outlive that run — do
        // not destroy the imager from inside its own callback.
        if (!imagingThread_.joinable()) return;
        if (parkedThread_.joinable()) parkedThread_.detach(); // unreachable in practice; never abandon a thread object
        parkedThread_ = std::move(imagingThread_);
        return;
    }
    if (imagingThread_.joinable()) imagingThread_.join();
    if (parkedThread_.joinable()) parkedThread_.join();
}

void DiskImager::imagingWorker(int driveIndex, std::string destPath, ProgressCallback onProgress,
                             ImageFormat format, EwfOptions ewfOpts, std::string volumePath) {
    DiskReader reader;
    bool opened = false;
    if (isWin32VolumeDevicePath(volumePath)) {
        opened = reader.openVolumePath(volumePath);
    } else if (!volumePath.empty()) {
        opened = reader.attachEvidenceImage(volumePath);
    } else if (driveIndex >= 0) {
        opened = reader.openDrive(driveIndex);
    }
    if (!opened) {
        if (onProgress) onProgress(0, 0);
        isRunning_ = false;
        return;
    }
    imagingRun(reader, destPath, onProgress, format, ewfOpts);
}

namespace {

void appendHex(std::string& out, const uint8_t* p, size_t n) {
    static const char kHex[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) {
        out += kHex[p[i] >> 4];
        out += kHex[p[i] & 0xf];
    }
}

// Three 16-byte windows (head / mid / tail). Prefix-verify only sees the first
// 1 MiB of a .part; two same-size volumes that share that window used to resume
// into a hybrid image. ponytail: windows that match all three still collide.
std::string sourceContentFingerprint(DiskReader& reader, uint64_t sizeBytes) {
    auto hexAt = [&](uint64_t off) {
        uint8_t buf[16] = {};
        if (sizeBytes >= 16 && off + 16 <= sizeBytes) {
            (void)reader.readBytes(off, 16, buf);
        }
        std::string h;
        appendHex(h, buf, 16);
        return h;
    };
    std::string k = ":fp=";
    k += hexAt(0);
    if (sizeBytes >= 48) {
        k += '.';
        k += hexAt(sizeBytes / 2);
        k += '.';
        k += hexAt(sizeBytes - 16);
    }
    return k;
}

// B2: identity of the imaging source — a resume may only continue from a
// sidecar whose sourceKey matches. RAID uses VirtualRaid::resumeKey();
// drive/memory add content fingerprints so same-size sources do not collide.
std::string imagingSourceKey(DiskReader& reader, uint64_t sizeBytes) {
    if (auto raid = reader.raidBackend()) return raid->resumeKey();
    const int idx = reader.getDriveIndex();
    if (idx >= 0) {
        return "drive:" + std::to_string(idx) + ":" + std::to_string(sizeBytes)
            + sourceContentFingerprint(reader, sizeBytes);
    }
    if (reader.hasMemoryVolume()) {
        return "memory:" + std::to_string(sizeBytes)
            + sourceContentFingerprint(reader, sizeBytes);
    }
    const std::string path = reader.imageSourcePath();
    if (!path.empty()) {
        const char* kind = isWin32VolumeDevicePath(path) ? "volume:" : "image:";
        return std::string(kind) + path + ":" + std::to_string(sizeBytes)
            + sourceContentFingerprint(reader, sizeBytes);
    }
    return "src:" + std::to_string(sizeBytes)
        + sourceContentFingerprint(reader, sizeBytes);
}

std::string jsonEscape(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char c : in) {
        if (c == '\\') out += "\\\\";
        else if (c == '"') out += "\\\"";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c >= 0x20) out.push_back(static_cast<char>(c));
    }
    return out;
}

bool writeResumeSidecar(const std::string& sidePath, const std::string& sourceKey,
                        uint64_t totalBytes, uint64_t doneBytes, uint32_t sectorSize,
                        const crypto::Md5& md5) {
    crypto::Md5State st;
    if (!md5.saveState(st)) return false;
    uint8_t blob[92];
    serializeMd5State(st, blob);
    std::ofstream f(utf8Path(sidePath), std::ios::binary | std::ios::out | std::ios::trunc);
    if (!f.is_open()) return false;
    f << "{\n"
      << "  \"format\": \"" << kSidecarFormat << "\",\n"
      << "  \"sourceKey\": \"" << jsonEscape(sourceKey) << "\",\n"
      << "  \"totalBytes\": " << totalBytes << ",\n"
      << "  \"doneBytes\": " << doneBytes << ",\n"
      << "  \"sectorSize\": " << sectorSize << ",\n"
      << "  \"md5StateVersion\": " << kMd5StateVersion << ",\n"
      << "  \"md5StateBase64\": \"" << b64Encode(blob, sizeof(blob)) << "\",\n"
      << "  \"appVersion\": \"byteback-native-1\"\n"
      << "}\n";
    return f.good();
}

// B2 forensic rule: a resumed image is byte-identical to a one-shot run, or
// the resume must clearly fail. Two gates decide that, and BOTH must pass
// before the .part is trusted:
//
//   1) Prefix integrity — stream the .part's [0, resumeBytes) through a fresh
//      MD5 and require the resulting midstream state to equal the sidecar's
//      serialized state. A corrupt, truncated, tampered or fabricated pair
//      (sidecar/.part disagree in any byte) fails here instead of producing a
//      silently wrong digest over wrong bytes. The reseeded context is also
//      the one the run continues with, so `loadState` never has to trust the
//      sidecar blob on its own.
//
//   2) Source identity — the sidecar's sourceKey includes geometry plus a
//      three-window content fingerprint (head/mid/tail). Prefix-verify still
//      samples the first 1 MiB of the .part so a swapped source that collides
//      on the fingerprint still fails here when the window differs.
//
// Ceiling: sources matching all three 16-byte fingerprint windows AND the
// first kResumeSampleWindow of a .part stay confusable — full certainty would
// require re-reading the entire prefix, which is the work resume exists to avoid.
constexpr uint64_t kResumeSampleWindow = 1024ull * 1024ull;

bool verifyResumePrefix(const std::string& partPath, uint64_t resumeBytes,
                        DiskReader& reader, crypto::Md5& reseeded, std::string& why) {
    reseeded = crypto::Md5();
    std::ifstream f(utf8Path(partPath), std::ios::binary);
    if (!f.is_open()) {
        why = "part reopen failed";
        return false;
    }
    std::vector<uint8_t> buf(static_cast<size_t>(std::min<uint64_t>(resumeBytes, 1024ull * 1024ull)));
    std::vector<uint8_t> head; // sample window as it exists in the .part
    uint64_t off = 0;
    while (off < resumeBytes) {
        const size_t want = static_cast<size_t>(std::min<uint64_t>(buf.size(), resumeBytes - off));
        f.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(want));
        if (static_cast<size_t>(f.gcount()) != want) {
            why = "part shortened under resume";
            return false;
        }
        reseeded.update(buf.data(), want);
        if (head.empty()) {
            const size_t win = static_cast<size_t>(std::min<uint64_t>(resumeBytes, kResumeSampleWindow));
            head.assign(buf.data(), buf.data() + win);
        }
        off += want;
    }

    const uint64_t win = std::min<uint64_t>(resumeBytes, kResumeSampleWindow);
    std::vector<uint8_t> src(static_cast<size_t>(win), 0);
    const auto res = reader.readSectors(0, static_cast<uint32_t>(win), src.data());
    if (!res.success || res.bytesRead < win) {
        // Resilient sector-by-sector sample: a bad sector inside the first 1 MiB
        // was zero-filled during the original pass, so bisecting matches what was written.
        uint32_t ss = reader.getSectorSize();
        if (ss == 0) ss = 512;
        bool anyReadable = false;
        for (uint64_t off2 = 0; off2 < win; off2 += ss) {
            const uint32_t step = static_cast<uint32_t>(std::min<uint64_t>(ss, win - off2));
            const auto sr = reader.readSectors(off2, step, src.data() + off2);
            if (sr.success && sr.bytesRead >= step) anyReadable = true;
            else std::memset(src.data() + off2, 0, step);
        }
        if (!anyReadable) {
            why = "source sample unreadable";
            return false;
        }
    }
    if (std::memcmp(head.data(), src.data(), static_cast<size_t>(win)) != 0) {
        why = "source changed since the cancelled run";
        return false;
    }
    return true;
}

bool statesMatch(const crypto::Md5& live, const crypto::Md5State& sidecarState) {
    crypto::Md5State a;
    if (!live.saveState(a)) return false;
    uint8_t blobA[92], blobB[92];
    serializeMd5State(a, blobA);
    serializeMd5State(sidecarState, blobB);
    return std::memcmp(blobA, blobB, sizeof(blobA)) == 0;
}

bool parsePhysicalDriveTarget(const std::string& path, int& outDiskNum) {
    const char* p = nullptr;
    if (path.rfind("\\\\.\\PhysicalDrive", 0) == 0 || path.rfind("\\\\?\\PhysicalDrive", 0) == 0) {
        p = path.c_str() + 17;
    } else {
        return false;
    }
    if (*p == '\0') return false;
    int val = -1;
    const char* end = path.c_str() + path.size();
    auto [ptr, ec] = std::from_chars(p, end, val);
    if (ec != std::errc{} || ptr != end || val < 0 || val >= 64) return false;
    outDiskNum = val;
    return true;
}

#ifdef _WIN32
struct LockedVolumeGuard {
    std::vector<HANDLE> handles;
    void unlockAll() {
        for (HANDLE h : handles) {
            if (h != INVALID_HANDLE_VALUE) {
                DWORD br = 0;
                DeviceIoControl(h, FSCTL_UNLOCK_VOLUME, nullptr, 0, nullptr, 0, &br, nullptr);
                CloseHandle(h);
            }
        }
        handles.clear();
    }
    ~LockedVolumeGuard() {
        unlockAll();
    }
    bool lockAndDismountForDisk(DWORD diskNumber) {
        wchar_t volName[MAX_PATH]{};
        HANDLE findH = FindFirstVolumeW(volName, MAX_PATH);
        if (findH == INVALID_HANDLE_VALUE) return true;
        do {
            size_t len = wcslen(volName);
            if (len > 0 && volName[len - 1] == L'\\') volName[len - 1] = L'\0';
            HANDLE qh = CreateFileW(volName, 0,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                    OPEN_EXISTING, 0, nullptr);
            if (qh == INVALID_HANDLE_VALUE) continue;
            bool onTarget = false;
            std::vector<uint8_t> extBuf(sizeof(VOLUME_DISK_EXTENTS) + 16 * sizeof(DISK_EXTENT), 0);
            DWORD br = 0;
            for (;;) {
                auto* vde = reinterpret_cast<VOLUME_DISK_EXTENTS*>(extBuf.data());
                if (DeviceIoControl(qh, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, nullptr, 0,
                                    vde, static_cast<DWORD>(extBuf.size()), &br, nullptr)) {
                    for (DWORD i = 0; i < vde->NumberOfDiskExtents; ++i) {
                        if (vde->Extents[i].DiskNumber == diskNumber) {
                            onTarget = true;
                            break;
                        }
                    }
                    break;
                }
                if (GetLastError() != ERROR_MORE_DATA ||
                    extBuf.size() > sizeof(VOLUME_DISK_EXTENTS) + 256 * sizeof(DISK_EXTENT)) {
                    break;
                }
                extBuf.resize(extBuf.size() + 16 * sizeof(DISK_EXTENT), 0);
            }
            CloseHandle(qh);
            if (!onTarget) continue;

            HANDLE vh = CreateFileW(volName, GENERIC_READ | GENERIC_WRITE,
                                    FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                    OPEN_EXISTING, 0, nullptr);
            if (vh == INVALID_HANDLE_VALUE) {
                FindVolumeClose(findH);
                unlockAll();
                return false;
            }
            bool lockedOk = false;
            for (int attempt = 0; attempt < 5; ++attempt) {
                DWORD dummy = 0;
                if (DeviceIoControl(vh, FSCTL_LOCK_VOLUME, nullptr, 0, nullptr, 0, &dummy, nullptr)) {
                    lockedOk = true;
                    break;
                }
                Sleep(100);
            }
            if (!lockedOk) {
                CloseHandle(vh);
                FindVolumeClose(findH);
                unlockAll();
                return false;
            }
            handles.push_back(vh);
            bool dismountedOk = false;
            for (int attempt = 0; attempt < 5; ++attempt) {
                DWORD dummy = 0;
                if (DeviceIoControl(vh, FSCTL_DISMOUNT_VOLUME, nullptr, 0, nullptr, 0, &dummy, nullptr)) {
                    dismountedOk = true;
                    break;
                }
                Sleep(100);
            }
            if (!dismountedOk) {
                FindVolumeClose(findH);
                unlockAll();
                return false;
            }
        } while (FindNextVolumeW(findH, volName, MAX_PATH));
        FindVolumeClose(findH);
        return true;
    }
};
#endif
} // namespace

void DiskImager::imagingRun(DiskReader& reader, const std::string& destPath, ProgressCallback onProgress,
                            ImageFormat format, EwfOptions ewfOpts) {
    // Multipass rescue replaces the sequential path for RAW when configured
    // (bb_image_start_v2). EWF stays sequential: the format is stream-only
    // and cannot patch out-of-order sectors.
    if (format == ImageFormat::Raw && rescueModeEnabled_) {
        imagingRunRescue(reader, destPath, onProgress);
        return;
    }
    badSectorReads_.store(0);
    lastImageMd5_.clear();
    lastImageSha256_.clear();
    auto fail = [&]() {
        if (onProgress) onProgress(0, 0);
        isRunning_ = false;
    };

    if (const uint32_t tms = readTimeoutMs_.load(); tms > 0) {
        reader.setReadTimeoutMs(tms);
    }
    uint64_t diskSize = reader.getDiskSize();
    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;
    uint64_t totalSectors = diskSize / sectorSize;

    // Split-RAW mode (e.g. 4 GiB - 1 MiB segments for FAT32 target drives):
    // writes <destPath>.001, <destPath>.002, ... with CA-037 bad-sector bisection
    // and continuous MD5/SHA-256.
    const uint64_t splitBytes = (format == ImageFormat::Raw) ? splitSizeBytes_.load() : 0ull;
    if (splitBytes > 0) {
        uint32_t cs = (16 * 1024 * 1024) / sectorSize;
        if (chunkSectorsOverride_ != 0) cs = chunkSectorsOverride_;
        if (cs == 0) cs = 1;
        auto buf = MemoryPool::getInstance().acquireBuffer(cs * sectorSize);
        crypto::Md5 md5;
        crypto::Sha256 sha256;
        uint32_t partIdx = 1;
        uint64_t partWritten = 0;
        std::ofstream seg;
        auto openNextSeg = [&]() -> bool {
            if (seg.is_open()) { seg.flush(); seg.close(); }
            char suffix[16];
            std::snprintf(suffix, sizeof(suffix), ".%03u", partIdx++);
            seg.open(utf8Path(destPath + suffix), std::ios::binary | std::ios::out | std::ios::trunc);
            partWritten = 0;
            return seg.is_open();
        };
        if (!openNextSeg()) { fail(); return; }
        uint64_t sector = 0;
        bool writeOk = true;
        while (sector < totalSectors && isRunning_) {
            const uint32_t nSec = static_cast<uint32_t>(std::min<uint64_t>(cs, totalSectors - sector));
            const uint32_t nBytes = nSec * sectorSize;
            // CA-037 bisection: isolate individual bad sectors instead of wiping the whole chunk.
            struct SubRead { uint64_t sector; uint32_t sectors; };
            std::vector<SubRead> subReads{{sector, nSec}};
            while (!subReads.empty()) {
                if (!isRunning_) break;
                const auto sub = subReads.back();
                subReads.pop_back();
                const uint32_t want = sub.sectors * sectorSize;
                uint8_t* dst = buf->data() + (sub.sector - sector) * sectorSize;
                auto rr = reader.readSectors(sub.sector * sectorSize, want, dst);
                if ((!rr.success || rr.bytesRead < want) && sub.sectors > 1) {
                    const uint32_t half = sub.sectors / 2;
                    subReads.push_back({sub.sector + half, sub.sectors - half});
                    subReads.push_back({sub.sector, half});
                    continue;
                }
                if (!rr.success || rr.bytesRead == 0) {
                    std::memset(dst, 0, want);
                    badSectorReads_.fetch_add(sub.sectors);
                    continue;
                }
                if (rr.paddedZeros && rr.bytesRead == want) {
                    badSectorReads_.fetch_add(sub.sectors);
                }
                if (rr.bytesRead < want) {
                    const size_t missing = want - rr.bytesRead;
                    std::memset(dst + rr.bytesRead, 0, missing);
                    badSectorReads_.fetch_add((missing + sectorSize - 1) / sectorSize);
                }
            }
            if (!isRunning_) break;
            size_t off = 0;
            while (off < nBytes) {
                if (partWritten >= splitBytes) {
                    if (!openNextSeg()) { writeOk = false; break; }
                }
                const size_t take = static_cast<size_t>(std::min<uint64_t>(nBytes - off, splitBytes - partWritten));
                seg.write(reinterpret_cast<const char*>(buf->data() + off), static_cast<std::streamsize>(take));
                if (!seg.good()) { writeOk = false; break; }
                partWritten += take;
                off += take;
            }
            if (!writeOk) break;
            md5.update(buf->data(), nBytes);
            sha256.update(buf->data(), nBytes);
            sector += nSec;
            if (onProgress && sector < totalSectors) onProgress(sector, totalSectors);
        }
        if (seg.is_open()) { seg.flush(); seg.close(); }
        if (!writeOk) { fail(); return; }
        const bool stopped = sector < totalSectors;
        lastRunStopped_.store(stopped);
        if (!stopped) {
            lastImageMd5_ = md5.finalHex();
            lastImageSha256_ = sha256.finalHex();
        }
        isRunning_ = false;
        if (onProgress) onProgress(totalSectors, totalSectors);
        return;
    }

    // Direct raw physical-drive cloning path (e.g. \\.\PhysicalDrive2).
    // Never creates .part files or renames device paths; locks/dismounts
    // target volumes and writes sector-aligned buffers with NO_BUFFERING.
    int rawTargetDiskNum = -1;
    if (format == ImageFormat::Raw && parsePhysicalDriveTarget(destPath, rawTargetDiskNum)) {
#ifdef _WIN32
        LockedVolumeGuard volGuard;
        if (!volGuard.lockAndDismountForDisk(static_cast<DWORD>(rawTargetDiskNum))) {
            fail();
            return;
        }
        const std::wstring wideDest = utf8Path(destPath).wstring();
        HANDLE dstH = CreateFileW(
            wideDest.c_str(), GENERIC_WRITE | GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
            FILE_FLAG_NO_BUFFERING | FILE_FLAG_WRITE_THROUGH, nullptr);
        if (dstH == INVALID_HANDLE_VALUE) {
            fail();
            return;
        }
        // Query destination physical drive sector geometry so FILE_FLAG_NO_BUFFERING
        // writes satisfy destination alignment (including 512B -> 4Kn clones).
        uint32_t dstSectorSize = sectorSize;
        uint64_t dstDiskSize = 0;
        {
            DISK_GEOMETRY_EX geom{};
            DWORD br = 0;
            if (DeviceIoControl(dstH, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, nullptr, 0,
                                &geom, sizeof(geom), &br, nullptr)) {
                const uint32_t bps = geom.Geometry.BytesPerSector;
                if (bps >= 512u && (bps & (bps - 1u)) == 0u) {
                    dstSectorSize = bps;
                }
                if (geom.DiskSize.QuadPart > 0) {
                    dstDiskSize = static_cast<uint64_t>(geom.DiskSize.QuadPart);
                }
            }
        }
        const uint32_t writeAlign = std::max<uint32_t>(sectorSize, dstSectorSize);
        const uint64_t srcTotalBytes = totalSectors * static_cast<uint64_t>(sectorSize);
        const uint64_t paddedTotalBytes =
            (srcTotalBytes == 0)
                ? 0ull
                : (((srcTotalBytes + writeAlign - 1ull) / writeAlign) * writeAlign);
        if (dstDiskSize > 0 && dstDiskSize < paddedTotalBytes) {
            CloseHandle(dstH);
            fail();
            return;
        }
        const uint32_t sectorsPerAlign = std::max<uint32_t>(1u, writeAlign / sectorSize);
        uint32_t cs = (4u * 1024u * 1024u) / sectorSize;
        if (chunkSectorsOverride_ != 0) cs = chunkSectorsOverride_;
        if (cs == 0) cs = 1;
        cs = ((cs + sectorsPerAlign - 1u) / sectorsPerAlign) * sectorsPerAlign;
        const size_t allocBytes =
            ((static_cast<size_t>(cs) * sectorSize + writeAlign - 1u) / writeAlign) * writeAlign;
        auto* alignedBuf = static_cast<uint8_t*>(
            VirtualAlloc(nullptr, allocBytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
        if (!alignedBuf) {
            CloseHandle(dstH);
            fail();
            return;
        }
        crypto::Md5 md5;
        crypto::Sha256 sha256;
        uint64_t sector = 0;
        bool writeOk = true;
        while (sector < totalSectors && isRunning_) {
            const uint32_t nSec = static_cast<uint32_t>(std::min<uint64_t>(cs, totalSectors - sector));
            const uint32_t nBytes = nSec * sectorSize;
            struct SubRead { uint64_t sector; uint32_t sectors; };
            std::vector<SubRead> subReads{{sector, nSec}};
            while (!subReads.empty()) {
                if (!isRunning_) break;
                const auto sub = subReads.back();
                subReads.pop_back();
                const uint32_t want = sub.sectors * sectorSize;
                uint8_t* dst = alignedBuf + (sub.sector - sector) * sectorSize;
                auto rr = reader.readSectors(sub.sector * sectorSize, want, dst);
                if ((!rr.success || rr.bytesRead < want) && sub.sectors > 1) {
                    const uint32_t half = sub.sectors / 2;
                    subReads.push_back({sub.sector + half, sub.sectors - half});
                    subReads.push_back({sub.sector, half});
                    continue;
                }
                if (!rr.success || rr.bytesRead == 0) {
                    std::memset(dst, 0, want);
                    badSectorReads_.fetch_add(sub.sectors);
                    continue;
                }
                if (rr.paddedZeros && rr.bytesRead == want) {
                    badSectorReads_.fetch_add(sub.sectors);
                }
                if (rr.bytesRead < want) {
                    const size_t missing = want - rr.bytesRead;
                    std::memset(dst + rr.bytesRead, 0, missing);
                    badSectorReads_.fetch_add((missing + sectorSize - 1) / sectorSize);
                }
            }
            if (!isRunning_) break;
            const uint32_t writeBytes = static_cast<uint32_t>(
                ((static_cast<uint64_t>(nBytes) + writeAlign - 1ull) / writeAlign) * writeAlign);
            if (writeBytes > nBytes) {
                std::memset(alignedBuf + nBytes, 0, writeBytes - nBytes);
            }
            DWORD written = 0;
            if (!WriteFile(dstH, alignedBuf, writeBytes, &written, nullptr) || written != writeBytes) {
                writeOk = false;
                break;
            }
            md5.update(alignedBuf, nBytes);
            sha256.update(alignedBuf, nBytes);
            sector += nSec;
            if (onProgress && sector < totalSectors) onProgress(sector, totalSectors);
        }
        FlushFileBuffers(dstH);
        DWORD propDummy = 0;
        DeviceIoControl(dstH, IOCTL_DISK_UPDATE_PROPERTIES, nullptr, 0, nullptr, 0, &propDummy, nullptr);
        VirtualFree(alignedBuf, 0, MEM_RELEASE);
        CloseHandle(dstH);
        if (!writeOk) { fail(); return; }
        const bool stopped = sector < totalSectors;
        lastRunStopped_.store(stopped);
        if (!stopped) {
            lastImageMd5_ = md5.finalHex();
            lastImageSha256_ = sha256.finalHex();
        }
        isRunning_ = false;
        if (onProgress) onProgress(totalSectors, totalSectors);
        return;
#else
        fail();
        return;
#endif
    }

    uint32_t chunkSectors = (16 * 1024 * 1024) / sectorSize;
    if (chunkSectorsOverride_ != 0) chunkSectors = chunkSectorsOverride_;
    if (chunkSectors == 0) chunkSectors = 1;
    const uint32_t chunkSize = chunkSectors * sectorSize;
    auto poolBuf = MemoryPool::getInstance().acquireBuffer(chunkSize);

    const uint64_t sizeBytes = totalSectors * sectorSize;
    const std::string srcKey = imagingSourceKey(reader, sizeBytes);

    const std::string partPath = destPath + ".part";
    const std::string sidePath = destPath + ".part.json";

    std::ofstream rawOut;
    std::unique_ptr<EwfWriter> ewf;
    crypto::Md5 rawMd5;
    crypto::Sha256 imgSha256;
    std::vector<std::pair<uint64_t, uint64_t>> failedSectorRuns; // D1

    // B2: resume state (RAW only).
    uint64_t startSector = 0;
    bool resumed = false;

    if (format == ImageFormat::Ewf) {
        ewf = std::make_unique<EwfWriter>();
        if (ewfOpts.examiner.empty()) ewfOpts.examiner = "Byteback";
        if (!ewf->open(destPath, totalSectors, sectorSize, ewfOpts)) {
            fail();
            return;
        }
    } else {
        // Look for a resumable .part: the sidecar must match the source, the
        // geometry and the total size, and the .part must actually hold at
        // least doneBytes. Anything else means a FRESH restart that deletes
        // the stale artifacts first (logged; raw imaging has no result object
        // beyond lastImageMd5/progress, so the note goes to the log).
        bool sidecarPresent = false;
        if (allowResume_.load()) {
            std::ifstream side(utf8Path(sidePath), std::ios::binary);
            sidecarPresent = side.is_open();
        }
        uint64_t resumeBytes = 0;
        std::string resumeMd5B64;
        if (sidecarPresent) {
            std::ifstream side(utf8Path(sidePath), std::ios::binary);
            std::string json((std::istreambuf_iterator<char>(side)),
                             std::istreambuf_iterator<char>());
            side.close();
            std::string fmt, sideSrcKey, md5B64;
            uint64_t totalBytes = 0, doneBytes = 0, sectorSizeSide = 0, md5Version = 0;
            if (jsonFindString(json, "format", fmt) &&
                jsonFindString(json, "sourceKey", sideSrcKey) &&
                jsonFindString(json, "md5StateBase64", md5B64) &&
                jsonFindU64(json, "totalBytes", totalBytes) &&
                jsonFindU64(json, "doneBytes", doneBytes) &&
                jsonFindU64(json, "sectorSize", sectorSizeSide) &&
                jsonFindU64(json, "md5StateVersion", md5Version) &&
                fmt == kSidecarFormat && md5Version == kMd5StateVersion &&
                totalBytes == sizeBytes &&
                sectorSizeSide == sectorSize &&
                sideSrcKey == srcKey &&
                doneBytes <= totalBytes &&
                doneBytes % sectorSize == 0) {
                resumeBytes = doneBytes;
                resumeMd5B64 = md5B64;
            }
        }

        if (resumeBytes > 0) {
            std::error_code ec;
            const bool partOk = std::filesystem::exists(utf8Path(partPath), ec) && !ec &&
                                std::filesystem::file_size(utf8Path(partPath), ec) >= resumeBytes && !ec;
            if (partOk) {
                ec.clear();
                std::filesystem::resize_file(utf8Path(partPath), resumeBytes, ec);
                crypto::Md5State st;
                std::vector<uint8_t> blob;
                if (!ec && b64Decode(resumeMd5B64, blob) &&
                    deserializeMd5State(blob.data(), blob.size(), st)) {
                    crypto::Md5 reseeded;
                    std::string why;
                    if (verifyResumePrefix(partPath, resumeBytes, reader, reseeded, why) &&
                        statesMatch(reseeded, st)) {
                        rawOut.open(utf8Path(partPath), std::ios::binary | std::ios::out | std::ios::app);
                        if (rawOut.is_open()) {
                            startSector = resumeBytes / sectorSize;
                            resumed = true;
                            rawMd5 = std::move(reseeded);
                        }
                    } else {
                        std::cerr << "[byteback] imaging resume rejected: "
                                  << (why.empty() ? "prefix does not match sidecar state" : why)
                                  << "; restarting " << partPath << " from zero" << std::endl;
                    }
                }
            }
            if (!resumed) {
                // Sidecar said resume but the artifacts disagree — fresh.
                std::cerr << "[byteback] imaging resume unusable; restarting "
                          << partPath << " from zero" << std::endl;
            }
        }
        if (!resumed) {
            std::error_code ec;
            std::filesystem::remove(utf8Path(partPath), ec);
            std::filesystem::remove(utf8Path(sidePath), ec);
            rawOut.open(utf8Path(partPath), std::ios::binary | std::ios::out | std::ios::trunc);
        }
        if (!rawOut.is_open()) {
            fail();
            return;
        }
    }

    uint64_t sector = startSector;
    bool writeOk = true;
    uint64_t deadChunkStreak = 0;

    while (sector < totalSectors) {
        if (!isRunning_) break;

        uint32_t sectorsToRead = std::min<uint64_t>(chunkSectors, totalSectors - sector);
        uint32_t bytesToRead = sectorsToRead * sectorSize;
        uint64_t chunkFailedSectors = 0;

        // CA-037: a failed 16MB chunk used to be zero-filled wholesale — one
        // bad sector silently punched a 16MB hole in the forensic image.
        // Retry halving down to single sectors (same policy as the carver's
        // CA-007 path), zero-fill only the sectors that truly failed, and
        // count each of them in badSectorReads_. Sub-reads are processed in
        // disk order, so the chunk buffer stays byte-exact.
        struct SubRead { uint64_t sector; uint32_t sectors; };
        std::vector<SubRead> subReads{{sector, sectorsToRead}};
        while (!subReads.empty()) {
            if (!isRunning_) break;
            const auto sub = subReads.back();
            subReads.pop_back();
            const uint32_t want = sub.sectors * sectorSize;
            uint8_t* dst = poolBuf->data() + (sub.sector - sector) * sectorSize;
            auto res = reader.readSectors(sub.sector * sectorSize, want, dst);
            if ((!res.success || res.bytesRead < want) && sub.sectors > 1) {
                const uint32_t half = sub.sectors / 2;
                subReads.push_back({sub.sector + half, sub.sectors - half});
                subReads.push_back({sub.sector, half});
                continue;
            }
            if (!res.success || res.bytesRead == 0) {
                badSectorReads_.fetch_add(sub.sectors);
                chunkFailedSectors += sub.sectors;
                std::memset(dst, 0, want);
                failedSectorRuns.push_back({sub.sector, sub.sectors}); // D1
                continue;
            }
            if (res.paddedZeros && res.bytesRead == want) {
                badSectorReads_.fetch_add(sub.sectors);
                failedSectorRuns.push_back({sub.sector, sub.sectors});
            }
            if (res.bytesRead < want) {
                // Short-but-successful read (device EOD, flaky link): the
                // chunk advances a full chunk regardless, so the tail must be
                // zero-padded — writing only bytesRead would shift every
                // following byte and silently corrupt the rest of the image.
                const size_t missing = want - res.bytesRead;
                std::memset(dst + res.bytesRead, 0, missing);
                const uint64_t missSectors = (missing + sectorSize - 1) / sectorSize;
                badSectorReads_.fetch_add(missSectors);
                chunkFailedSectors += missSectors;
                failedSectorRuns.push_back({sub.sector + res.bytesRead / sectorSize,
                                            missSectors}); // D1 (approx tail)
            }
        }
        if (!isRunning_) break;

        const uint8_t* outPtr = poolBuf->data();
        size_t outLen = bytesToRead;

        if (ewf) {
            if (!ewf->write(outPtr, outLen)) {
                writeOk = false;
                break;
            }
            imgSha256.update(outPtr, outLen);
        } else {
            rawOut.write(reinterpret_cast<const char*>(outPtr), static_cast<std::streamsize>(outLen));
            if (!rawOut.good()) {
                writeOk = false;
                break;
            }
            rawMd5.update(outPtr, outLen);
            imgSha256.update(outPtr, outLen);
        }

        sector += sectorsToRead;

        // ddrescue-style skip: after 8 consecutive fully-dead chunks, jump
        // ahead an exponentially-growing span instead of bisecting every
        // dead sector — a dead 16 MiB chunk otherwise costs ~65k timed-out
        // reads. Skipped spans are written as zeros and marked failed, so
        // the image stays byte-exact and honest.
        if (chunkFailedSectors == sectorsToRead) {
            ++deadChunkStreak;
            if (deadChunkStreak >= 8 && sector < totalSectors) {
                uint64_t leftSectors = chunkSectors *
                    (1ull << std::min<uint64_t>(deadChunkStreak - 8, 6));
                leftSectors = std::min(leftSectors, totalSectors - sector);
                std::memset(poolBuf->data(), 0, bytesToRead);
                uint64_t wroteSectors = 0;
                while (wroteSectors < leftSectors && isRunning_) {
                    const uint32_t ns = static_cast<uint32_t>(
                        std::min<uint64_t>(leftSectors - wroteSectors, sectorsToRead));
                    const uint32_t nb = ns * sectorSize;
                    if (ewf) {
                        if (!ewf->write(poolBuf->data(), nb)) { writeOk = false; break; }
                        imgSha256.update(poolBuf->data(), nb);
                    } else {
                        rawOut.write(reinterpret_cast<const char*>(poolBuf->data()), nb);
                        if (!rawOut.good()) { writeOk = false; break; }
                        rawMd5.update(poolBuf->data(), nb);
                        imgSha256.update(poolBuf->data(), nb);
                    }
                    wroteSectors += ns;
                }
                if (!writeOk) break;
                badSectorReads_.fetch_add(wroteSectors);
                failedSectorRuns.push_back({sector, wroteSectors});
                sector += wroteSectors;
                continue;
            }
        } else {
            deadChunkStreak = 0;
        }

        // The completion tick (current == total) is sent once, after the image is final.
        if (onProgress && sector < totalSectors) onProgress(sector, totalSectors);
    }

    if (!writeOk) {
        if (!ewf && rawOut.is_open()) {
            rawOut.close();
            // Keep the resume point current even after a write error.
            writeResumeSidecar(sidePath, srcKey,
                               totalSectors * sectorSize, sector * sectorSize, sectorSize, rawMd5);
        }
        fail();
        return;
    }

    // requestStop mid-image: sector never reached totalSectors. Close the
    // output honestly — a partial EWF keeps its tables (still readable) but
    // gets NO digest/done section and NO MD5, so a truncated acquisition can
    // never present itself as a verified image. RAW keeps .part + sidecar as
    // the exact resume point.
    const bool stoppedEarly = sector < totalSectors;

    if (ewf) {
        if (stoppedEarly) {
            if (!ewf->abort()) {
                fail();
                return;
            }
        } else {
            ewf->setAcquiryErrors(mergeSectorRuns(std::move(failedSectorRuns)));
            if (!ewf->finish()) {
                fail();
                return;
            }
        }
        if (!stoppedEarly) {
            lastImageMd5_ = ewf->md5Hex();
            lastImageSha256_ = imgSha256.finalHex();
        }
    } else {
        rawOut.close();
        if (stoppedEarly) {
            writeResumeSidecar(sidePath, srcKey,
                               totalSectors * sectorSize, sector * sectorSize, sectorSize, rawMd5);
        } else {
            // Trimming pass (RAW only) — ddrescue's return trip. Skipped
            // spans were zero-filled WITHOUT ever being read; dead-zone
            // edges are where marginal data most often survives, so retry
            // up to 64 sectors at each failed run's head and tail, patch
            // recovered sectors into the seekable .part, and re-digest
            // the file (patched bytes invalidate the streaming hash).
            // Bounded: at most 2*64 retries per run, one read each.
            // EWF is stream-only and keeps honest zeros + acquiry errors.
            std::string md5Hex;
            std::string sha256Hex;
            bool rehash = false;
            if (isRunning_ && !failedSectorRuns.empty()) {
                std::fstream part(utf8Path(partPath),
                                  std::ios::binary | std::ios::in | std::ios::out);
                if (part) {
                    // Merge adjacent runs first — per-chunk failure pushes
                    // arrive as separate runs; trimming each under its own
                    // edge budget would retry far more than 2*64 sectors.
                    failedSectorRuns = mergeSectorRuns(std::move(failedSectorRuns));
                    constexpr uint64_t kTrimEdge = 64;
                    std::vector<uint8_t> sbuf(sectorSize);
                    std::vector<std::pair<uint64_t, uint64_t>> stillBad;
                    uint64_t recovered = 0;
                    auto patch = [&](uint64_t s) -> bool {
                        auto res = reader.readSectors(s * sectorSize, sectorSize, sbuf.data());
                        if (!readComplete(res, sectorSize)) return false;
                        part.seekp(static_cast<std::streamoff>(s * sectorSize));
                        part.write(reinterpret_cast<const char*>(sbuf.data()), sectorSize);
                        return part.good();
                    };
                    for (const auto& run : failedSectorRuns) {
                        uint64_t first = run.first;
                        uint64_t end = run.first + run.second;
                        uint64_t n = 0;
                        while (first < end && n < kTrimEdge && isRunning_) {
                            if (!patch(first)) break;
                            ++first; ++n; ++recovered;
                        }
                        n = 0;
                        while (end > first && n < kTrimEdge && isRunning_) {
                            if (!patch(end - 1)) break;
                            --end; ++n; ++recovered;
                        }
                        if (first < end) stillBad.push_back({first, end - first});
                    }
                    part.flush();
                    part.close();
                    if (recovered > 0) {
                        uint64_t curBad = badSectorReads_.load();
                        while (curBad > 0) {
                            const uint64_t nextBad = (recovered >= curBad) ? 0 : (curBad - recovered);
                            if (badSectorReads_.compare_exchange_weak(curBad, nextBad)) break;
                        }
                        failedSectorRuns = mergeSectorRuns(std::move(stillBad));
                        rehash = true;
                    }
                }
            }
            if (rehash || resumed) {
                std::ifstream in(utf8Path(partPath), std::ios::binary);
                if (!in.is_open()) {
                    fail();
                    return;
                }
                crypto::Md5 md5;
                crypto::Sha256 sha;
                std::vector<char> rbuf(1 << 20);
                uint64_t hashedBytes = 0;
                while (in) {
                    in.read(rbuf.data(), static_cast<std::streamsize>(rbuf.size()));
                    const std::streamsize got = in.gcount();
                    if (got > 0) {
                        const auto* p = reinterpret_cast<const uint8_t*>(rbuf.data());
                        const size_t n = static_cast<size_t>(got);
                        if (rehash) md5.update(p, n);
                        sha.update(p, n);
                        hashedBytes += n;
                    }
                }
                if (in.bad() || (diskSize > 0 && hashedBytes == 0)) {
                    fail();
                    return;
                }
                md5Hex = rehash ? md5.finalHex() : rawMd5.finalHex();
                sha256Hex = sha.finalHex();
            } else {
                md5Hex = rawMd5.finalHex();
                sha256Hex = imgSha256.finalHex();
            }

            // Success: promote .part over the destination (removing any old
            // destination first — same overwrite policy as before) and clear
            // the resume bookkeeping.
            std::error_code ec;
            std::filesystem::remove(utf8Path(destPath), ec);
            ec.clear();
            std::filesystem::rename(utf8Path(partPath), utf8Path(destPath), ec);
            if (ec) {
                fail();
                return;
            }
            ec.clear();
            std::filesystem::remove(utf8Path(sidePath), ec);
            lastImageMd5_ = md5Hex;
            lastImageSha256_ = sha256Hex;
        }
    }

    // Completion tick (current == total) is the caller's end-of-job signal
    // (the NAPI bridge releases its ThreadSafeFunction on it), so it is sent
    // even for a cancelled run — lastRunStopped marks it unverified.
    lastRunStopped_.store(stoppedEarly);
    if (onProgress) onProgress(totalSectors, totalSectors);
    isRunning_ = false;
}

} // namespace byteback
