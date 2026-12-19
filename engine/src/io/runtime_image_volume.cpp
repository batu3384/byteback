#include "io/runtime_image_volume.h"

#include "recovery/path_util.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <stdexcept>
#include <utility>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winioctl.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace byteback {

namespace {

constexpr char kRtMapMagicV1[8] = {'B', 'B', 'R', 'T', 'I', 'M', 'G', '1'};
constexpr char kRtMapMagicV2[8] = {'B', 'B', 'R', 'T', 'I', 'M', 'G', '2'};
constexpr size_t kV1HeaderBytes = 24u;
constexpr size_t kV2HeaderBytes = 40u;

void wrLe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

void wrLe64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        p[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFFu);
    }
}

uint32_t rdLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t rdLe64(const uint8_t* p) {
    return static_cast<uint64_t>(rdLe32(p)) |
           (static_cast<uint64_t>(rdLe32(p + 4)) << 32);
}

int64_t steadyNowMs() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

bool atomicReplaceFile(const std::filesystem::path& tmpPath, const std::filesystem::path& dstPath) {
#ifdef _WIN32
    if (MoveFileExW(tmpPath.c_str(), dstPath.c_str(),
                    MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        return true;
    }
#endif
    std::error_code ec;
    std::filesystem::rename(tmpPath, dstPath, ec);
    if (ec) {
        std::filesystem::remove(dstPath, ec);
        ec.clear();
        std::filesystem::rename(tmpPath, dstPath, ec);
    }
    return !ec;
}

uint32_t sectorsInBlock(uint64_t blockIdx, uint64_t sourceSize, uint32_t blockSize, uint32_t sectorSize) {
    const uint64_t blkStart = blockIdx * blockSize;
    if (blkStart >= sourceSize) return 0;
    const uint64_t validLen = std::min<uint64_t>(blockSize, sourceSize - blkStart);
    return static_cast<uint32_t>((validLen + sectorSize - 1u) / sectorSize);
}

uint32_t bitmapBytesForBlock(uint64_t blockIdx, uint64_t sourceSize, uint32_t blockSize, uint32_t sectorSize) {
    const uint32_t n = sectorsInBlock(blockIdx, sourceSize, blockSize, sectorSize);
    return (n + 7u) / 8u;
}

} // namespace

RuntimeImageVolume::RuntimeImageVolume(std::shared_ptr<DiskReader> source,
                                       const std::string& destImagePath,
                                       uint32_t blockSizeBytes)
    : source_(std::move(source)),
      destPath_(destImagePath),
      mapPath_(destImagePath + ".rtmap"),
      ddrescueMapPath_(destImagePath + ".map"),
      blockSize_(blockSizeBytes ? blockSizeBytes : 65536u) {
    if (!source_ || (!source_->isOpen() && !source_->hasRaidBackend())) {
        throw std::runtime_error("RuntimeImageVolume: source reader is not open");
    }
    if (destPath_.empty()) {
        throw std::runtime_error("RuntimeImageVolume: destination image path is empty");
    }
    sectorSize_ = source_->getSectorSize();
    if (sectorSize_ == 0 || (sectorSize_ & (sectorSize_ - 1u)) != 0 || sectorSize_ > blockSize_) {
        sectorSize_ = 512u;
    }
    if ((blockSize_ % sectorSize_) != 0) {
        blockSize_ = ((blockSize_ + sectorSize_ - 1u) / sectorSize_) * sectorSize_;
    }

    sourceSize_ = source_->getDiskSize();
    if (sourceSize_ == 0) {
        throw std::runtime_error("RuntimeImageVolume: source size is zero");
    }

    totalBlocks_ = (sourceSize_ - 1u) / blockSize_ + 1u;
    totalPages_ = (totalBlocks_ - 1u) / kPageSize + 1u;
    const uint64_t totalDirs = (totalPages_ - 1u) / kDirSize + 1u;
    // 1M dirs * 4096 pages * 4096 blocks = 16T blocks (1 EiB @ 64 KiB blocks).
    if (totalDirs > (1ull << 20)) {
        throw std::runtime_error("RuntimeImageVolume: volume directory exceeds safety limit");
    }
    rootDir_.resize(static_cast<size_t>(totalDirs));
    lastFlushMs_.store(steadyNowMs(), std::memory_order_relaxed);

    const auto p = utf8Path(destPath_);
#ifdef _WIN32
    HANDLE h = CreateFileW(p.c_str(),
                           GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr,
                           OPEN_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL,
                           nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        throw std::runtime_error("RuntimeImageVolume: cannot open or create cache image file");
    }
    const bool newlyCreated = (GetLastError() != ERROR_ALREADY_EXISTS);
    LARGE_INTEGER existingSize{};
    const bool gotSize = (GetFileSizeEx(h, &existingSize) != 0);
    if (newlyCreated || (gotSize && existingSize.QuadPart == 0)) {
        // Mark cache file sparse BEFORE setting EOF length so multi-TB NTFS
        // files do not synchronously zero-fill gigabytes/terabytes on disk.
        DWORD bytesReturned = 0;
        (void)DeviceIoControl(h, FSCTL_SET_SPARSE, nullptr, 0, nullptr, 0,
                              &bytesReturned, nullptr);
        if (sourceSize_ <= static_cast<uint64_t>(std::numeric_limits<LONGLONG>::max())) {
            LARGE_INTEGER li{};
            li.QuadPart = static_cast<LONGLONG>(sourceSize_);
            if (SetFilePointerEx(h, li, nullptr, FILE_BEGIN)) {
                // Best-effort: 4 KiB-cluster NTFS caps single-file EOF at 16 TiB - 64 KiB;
                // even if pre-sizing a >=16 TiB sparse file returns ERROR_FILE_TOO_LARGE,
                // FSCTL_SET_SPARSE is active and positioned sparse writes still succeed.
                (void)SetEndOfFile(h);
            }
        }
    }
    imageHandle_ = static_cast<void*>(h);
#else
    const int fd = ::open(destPath_.c_str(), O_RDWR | O_CREAT, 0644);
    if (fd < 0) {
        throw std::runtime_error("RuntimeImageVolume: cannot open or create cache image file");
    }
    struct stat st{};
    if (::fstat(fd, &st) == 0 && st.st_size == 0) {
        if (sourceSize_ <= static_cast<uint64_t>(std::numeric_limits<off_t>::max())) {
            // Best-effort sparse pre-size (POSIX holes allocate zero blocks).
            (void)::ftruncate(fd, static_cast<off_t>(sourceSize_));
        }
    }
    imageFd_ = fd;
#endif

    loadExistingMap();
}

RuntimeImageVolume::~RuntimeImageVolume() {
    (void)flushMap();
    closeImageFile();
}

void RuntimeImageVolume::closeImageFile() {
#ifdef _WIN32
    if (imageHandle_ != nullptr) {
        CloseHandle(static_cast<HANDLE>(imageHandle_));
        imageHandle_ = nullptr;
    }
#else
    if (imageFd_ >= 0) {
        ::close(imageFd_);
        imageFd_ = -1;
    }
#endif
}

bool RuntimeImageVolume::readImageAt(uint64_t offset, uint8_t* dst, size_t len) const {
    if (len == 0) return true;
#ifdef _WIN32
    if (imageHandle_ == nullptr) return false;
    size_t done = 0;
    while (done < len) {
        const uint64_t cur = offset + done;
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - done, 0x40000000u));
        OVERLAPPED ov{};
        ov.Offset = static_cast<DWORD>(cur & 0xFFFFFFFFu);
        ov.OffsetHigh = static_cast<DWORD>(cur >> 32);
        DWORD got = 0;
        if (!ReadFile(static_cast<HANDLE>(imageHandle_), dst + done, chunk, &got, &ov) || got == 0) {
            return false;
        }
        done += static_cast<size_t>(got);
    }
    return true;
#else
    if (imageFd_ < 0) return false;
    size_t done = 0;
    while (done < len) {
        const ssize_t n = ::pread(imageFd_, dst + done, len - done,
                                  static_cast<off_t>(offset + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
#endif
}

bool RuntimeImageVolume::writeImageAt(uint64_t offset, const uint8_t* src, size_t len) const {
    if (len == 0) return true;
#ifdef _WIN32
    if (imageHandle_ == nullptr) return false;
    size_t done = 0;
    while (done < len) {
        const uint64_t cur = offset + done;
        const DWORD chunk = static_cast<DWORD>(std::min<size_t>(len - done, 0x40000000u));
        OVERLAPPED ov{};
        ov.Offset = static_cast<DWORD>(cur & 0xFFFFFFFFu);
        ov.OffsetHigh = static_cast<DWORD>(cur >> 32);
        DWORD written = 0;
        if (!WriteFile(static_cast<HANDLE>(imageHandle_), src + done, chunk, &written, &ov) ||
            written == 0) {
            return false;
        }
        done += static_cast<size_t>(written);
    }
    return true;
#else
    if (imageFd_ < 0) return false;
    size_t done = 0;
    while (done < len) {
        const ssize_t n = ::pwrite(imageFd_, src + done, len - done,
                                   static_cast<off_t>(offset + done));
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
#endif
}

bool RuntimeImageVolume::syncImageFile() const {
#ifdef _WIN32
    if (imageHandle_ == nullptr) return false;
    return FlushFileBuffers(static_cast<HANDLE>(imageHandle_)) != 0;
#else
    if (imageFd_ < 0) return false;
    return ::fsync(imageFd_) == 0;
#endif
}

uint8_t RuntimeImageVolume::getBlockStateLocked(uint64_t blockIdx) const {
    if (blockIdx >= totalBlocks_) return Untried;
    const uint64_t pageIdx = blockIdx >> kPageBits;
    const size_t dirIdx = static_cast<size_t>(pageIdx >> kDirBits);
    if (dirIdx >= rootDir_.size() || !rootDir_[dirIdx]) return Untried;
    const size_t pageInDir = static_cast<size_t>(pageIdx & (kDirSize - 1u));
    const StatePage* page = rootDir_[dirIdx]->pages[pageInDir].get();
    if (!page) return Untried;
    return page->states[static_cast<size_t>(blockIdx & (kPageSize - 1u))];
}

void RuntimeImageVolume::setBlockStateLocked(uint64_t blockIdx, uint8_t state) const {
    if (blockIdx >= totalBlocks_) return;
    const uint64_t pageIdx = blockIdx >> kPageBits;
    const size_t dirIdx = static_cast<size_t>(pageIdx >> kDirBits);
    if (dirIdx >= rootDir_.size()) return;
    const size_t pageInDir = static_cast<size_t>(pageIdx & (kDirSize - 1u));
    const size_t slot = static_cast<size_t>(blockIdx & (kPageSize - 1u));
    if (state == Untried) {
        if (!rootDir_[dirIdx] || !rootDir_[dirIdx]->pages[pageInDir]) return;
        rootDir_[dirIdx]->pages[pageInDir]->states[slot] = Untried;
        return;
    }
    if (!rootDir_[dirIdx]) {
        rootDir_[dirIdx] = std::make_unique<PageDir>();
    }
    if (!rootDir_[dirIdx]->pages[pageInDir]) {
        rootDir_[dirIdx]->pages[pageInDir] = std::make_unique<StatePage>();
        ++allocatedStatePages_;
    }
    rootDir_[dirIdx]->pages[pageInDir]->states[slot] = state;
}

void RuntimeImageVolume::loadExistingMap() {
    std::ifstream mf(utf8Path(mapPath_), std::ios::binary);
    if (!mf.is_open()) return;
    uint8_t hdr[kV2HeaderBytes]{};
    mf.read(reinterpret_cast<char*>(hdr), static_cast<std::streamsize>(kV1HeaderBytes));
    if (static_cast<size_t>(mf.gcount()) != kV1HeaderBytes) return;

    if (std::memcmp(hdr, kRtMapMagicV1, 8) == 0) {
        const uint64_t savedSize = rdLe64(hdr + 8);
        const uint32_t savedBlk = rdLe32(hdr + 16);
        (void)loadMapV1(mf, savedSize, savedBlk);
    } else if (std::memcmp(hdr, kRtMapMagicV2, 8) == 0) {
        const size_t rem = kV2HeaderBytes - kV1HeaderBytes;
        mf.read(reinterpret_cast<char*>(hdr + kV1HeaderBytes), static_cast<std::streamsize>(rem));
        if (static_cast<size_t>(mf.gcount()) != rem) return;
        (void)loadMapV2(mf, hdr);
    }
}

bool RuntimeImageVolume::loadMapV1(std::istream& mf, uint64_t savedSize, uint32_t savedBlk) {
    if (savedSize != sourceSize_ || savedBlk != blockSize_) return false;
    if (totalBlocks_ > (128ull << 20)) return false;

    std::vector<std::pair<uint64_t, std::array<uint8_t, kPageSize>>> stagedPages;
    uint64_t goodCount = 0;
    uint64_t badCount = 0;

    std::array<uint8_t, kPageSize> chunk{};
    uint64_t blkCursor = 0;
    while (blkCursor < totalBlocks_) {
        const size_t want = static_cast<size_t>(
            std::min<uint64_t>(static_cast<uint64_t>(kPageSize), totalBlocks_ - blkCursor));
        chunk.fill(Untried);
        mf.read(reinterpret_cast<char*>(chunk.data()), static_cast<std::streamsize>(want));
        if (static_cast<size_t>(mf.gcount()) != want) return false;

        bool anyNonZero = false;
        for (size_t i = 0; i < want; ++i) {
            const uint8_t s = chunk[i];
            if (s > Bad) return false; // v1 only defines Untried(0), Good(1), Bad(2)
            if (s == Good) {
                ++goodCount;
                anyNonZero = true;
            } else if (s == Bad) {
                ++badCount;
                anyNonZero = true;
            }
        }
        if (anyNonZero) {
            stagedPages.emplace_back(blkCursor >> kPageBits, chunk);
        }
        blkCursor += want;
    }

    std::unique_lock<std::shared_mutex> wlock(stateMu_);
    for (auto& d : rootDir_) d.reset();
    partialSectorGood_.clear();
    allocatedStatePages_ = 0;
    for (const auto& entry : stagedPages) {
        const uint64_t pageIdx = entry.first;
        const size_t dirIdx = static_cast<size_t>(pageIdx >> kDirBits);
        const size_t pageInDir = static_cast<size_t>(pageIdx & (kDirSize - 1u));
        if (!rootDir_[dirIdx]) rootDir_[dirIdx] = std::make_unique<PageDir>();
        auto page = std::make_unique<StatePage>();
        page->states = entry.second;
        rootDir_[dirIdx]->pages[pageInDir] = std::move(page);
        ++allocatedStatePages_;
    }
    goodBlocks_ = goodCount;
    badBlocks_ = badCount;
    partialBlocks_ = 0;
    return true;
}

bool RuntimeImageVolume::loadMapV2(std::istream& mf, const uint8_t* hdr) {
    const uint64_t savedSize = rdLe64(hdr + 8);
    const uint32_t savedBlk = rdLe32(hdr + 16);
    const uint32_t savedSec = rdLe32(hdr + 20);
    const uint32_t savedPageSize = rdLe32(hdr + 24);
    const uint32_t numSavedPages = rdLe32(hdr + 28);
    const uint32_t numPartialBlocks = rdLe32(hdr + 32);

    if (savedSize != sourceSize_ || savedBlk != blockSize_ ||
        savedSec != sectorSize_ || savedPageSize != static_cast<uint32_t>(kPageSize)) {
        return false;
    }
    if (numSavedPages > totalPages_ || numPartialBlocks > totalBlocks_) return false;

    std::vector<std::pair<uint64_t, std::array<uint8_t, kPageSize>>> stagedPages;
    stagedPages.reserve(numSavedPages);
    uint64_t goodCount = 0;
    uint64_t badCount = 0;
    uint64_t partialCount = 0;

    uint64_t prevPageIdx = 0;
    for (uint32_t i = 0; i < numSavedPages; ++i) {
        uint8_t idxBuf[8]{};
        mf.read(reinterpret_cast<char*>(idxBuf), sizeof(idxBuf));
        if (static_cast<size_t>(mf.gcount()) != sizeof(idxBuf)) return false;
        const uint64_t pageIdx = rdLe64(idxBuf);
        if (pageIdx >= totalPages_) return false;
        if (i > 0 && pageIdx <= prevPageIdx) return false;
        prevPageIdx = pageIdx;

        std::array<uint8_t, kPageSize> states{};
        mf.read(reinterpret_cast<char*>(states.data()), static_cast<std::streamsize>(kPageSize));
        if (static_cast<size_t>(mf.gcount()) != kPageSize) return false;

        const uint64_t pageFirstBlock = pageIdx << kPageBits;
        const uint64_t validCount = std::min<uint64_t>(static_cast<uint64_t>(kPageSize),
                                                       totalBlocks_ - pageFirstBlock);
        for (size_t j = 0; j < kPageSize; ++j) {
            if (j >= validCount) {
                states[j] = Untried;
                continue;
            }
            const uint8_t s = states[j];
            if (s > Partial) return false;
            if (s == Good) ++goodCount;
            else if (s == Bad) ++badCount;
            else if (s == Partial) ++partialCount;
        }
        stagedPages.emplace_back(pageIdx, states);
    }

    std::unordered_map<uint64_t, std::vector<uint8_t>> stagedPartials;
    stagedPartials.reserve(numPartialBlocks);
    uint64_t prevBlkIdx = 0;
    for (uint32_t i = 0; i < numPartialBlocks; ++i) {
        uint8_t recHdr[12]{};
        mf.read(reinterpret_cast<char*>(recHdr), sizeof(recHdr));
        if (static_cast<size_t>(mf.gcount()) != sizeof(recHdr)) return false;
        const uint64_t blkIdx = rdLe64(recHdr);
        const uint32_t bmLen = rdLe32(recHdr + 8);
        if (blkIdx >= totalBlocks_) return false;
        if (i > 0 && blkIdx <= prevBlkIdx) return false;
        prevBlkIdx = blkIdx;
        const uint32_t expectedLen = bitmapBytesForBlock(blkIdx, sourceSize_, blockSize_, sectorSize_);
        if (bmLen == 0 || bmLen != expectedLen) return false;

        std::vector<uint8_t> bm(bmLen, 0);
        mf.read(reinterpret_cast<char*>(bm.data()), static_cast<std::streamsize>(bmLen));
        if (static_cast<size_t>(mf.gcount()) != bmLen) return false;
        stagedPartials[blkIdx] = std::move(bm);
    }

    // Verify consistency: every Partial block in stagedPages must have a sector bitmap.
    if (partialCount != stagedPartials.size()) return false;
    for (const auto& entry : stagedPages) {
        const uint64_t pageFirstBlock = entry.first << kPageBits;
        const uint64_t validCount = std::min<uint64_t>(static_cast<uint64_t>(kPageSize),
                                                       totalBlocks_ - pageFirstBlock);
        for (uint64_t j = 0; j < validCount; ++j) {
            if (entry.second[static_cast<size_t>(j)] == Partial) {
                if (stagedPartials.find(pageFirstBlock + j) == stagedPartials.end()) {
                    return false;
                }
            }
        }
    }

    std::unique_lock<std::shared_mutex> wlock(stateMu_);
    for (auto& d : rootDir_) d.reset();
    allocatedStatePages_ = 0;
    for (const auto& entry : stagedPages) {
        const uint64_t pageIdx = entry.first;
        const size_t dirIdx = static_cast<size_t>(pageIdx >> kDirBits);
        const size_t pageInDir = static_cast<size_t>(pageIdx & (kDirSize - 1u));
        if (!rootDir_[dirIdx]) rootDir_[dirIdx] = std::make_unique<PageDir>();
        auto page = std::make_unique<StatePage>();
        page->states = entry.second;
        rootDir_[dirIdx]->pages[pageInDir] = std::move(page);
        ++allocatedStatePages_;
    }
    partialSectorGood_ = std::move(stagedPartials);
    goodBlocks_ = goodCount;
    badBlocks_ = badCount;
    partialBlocks_ = partialCount;
    return true;
}

bool RuntimeImageVolume::flushMap() const {
    std::lock_guard<std::mutex> flock(flushMu_);
    const uint64_t snapshotDirty = dirtyBlocksSinceFlush_.load(std::memory_order_acquire);
    (void)syncImageFile();

    // Copy only allocated non-empty pages and partial sector bitmaps under shared lock.
    std::vector<std::pair<uint64_t, std::array<uint8_t, kPageSize>>> pagesSnap;
    std::vector<std::pair<uint64_t, std::vector<uint8_t>>> partialsSnap;
    {
        std::shared_lock<std::shared_mutex> rlock(stateMu_);
        pagesSnap.reserve(static_cast<size_t>(allocatedStatePages_));
        for (size_t d = 0; d < rootDir_.size(); ++d) {
            const PageDir* dir = rootDir_[d].get();
            if (!dir) continue;
            for (size_t p = 0; p < kDirSize; ++p) {
                const StatePage* page = dir->pages[p].get();
                if (!page) continue;
                bool anyTouched = false;
                for (uint8_t s : page->states) {
                    if (s != Untried) {
                        anyTouched = true;
                        break;
                    }
                }
                if (anyTouched) {
                    const uint64_t pageIdx = (static_cast<uint64_t>(d) << kDirBits) | static_cast<uint64_t>(p);
                    pagesSnap.emplace_back(pageIdx, page->states);
                }
            }
        }
        partialsSnap.reserve(partialSectorGood_.size());
        for (const auto& kv : partialSectorGood_) {
            partialsSnap.emplace_back(kv.first, kv.second);
        }
    }
    std::sort(partialsSnap.begin(), partialsSnap.end(),
              [](const auto& a, const auto& b) { return a.first < b.first; });

    // 1. Atomic write of sparse v2 .rtmap sidecar (<path>.rtmap.tmp -> <path>.rtmap).
    const std::string rtTmpPath = mapPath_ + ".tmp";
    bool rtOk = false;
    {
        uint8_t hdr[kV2HeaderBytes]{};
        std::memcpy(hdr, kRtMapMagicV2, 8);
        wrLe64(hdr + 8, sourceSize_);
        wrLe32(hdr + 16, blockSize_);
        wrLe32(hdr + 20, sectorSize_);
        wrLe32(hdr + 24, static_cast<uint32_t>(kPageSize));
        wrLe32(hdr + 28, static_cast<uint32_t>(pagesSnap.size()));
        wrLe32(hdr + 32, static_cast<uint32_t>(partialsSnap.size()));
        wrLe32(hdr + 36, 0u);

        std::ofstream mf(utf8Path(rtTmpPath), std::ios::binary | std::ios::out | std::ios::trunc);
        if (mf.is_open()) {
            mf.write(reinterpret_cast<const char*>(hdr), static_cast<std::streamsize>(sizeof(hdr)));
            for (const auto& entry : pagesSnap) {
                uint8_t idxBuf[8]{};
                wrLe64(idxBuf, entry.first);
                mf.write(reinterpret_cast<const char*>(idxBuf), sizeof(idxBuf));
                mf.write(reinterpret_cast<const char*>(entry.second.data()),
                         static_cast<std::streamsize>(kPageSize));
            }
            for (const auto& entry : partialsSnap) {
                uint8_t recHdr[12]{};
                wrLe64(recHdr, entry.first);
                wrLe32(recHdr + 8, static_cast<uint32_t>(entry.second.size()));
                mf.write(reinterpret_cast<const char*>(recHdr), sizeof(recHdr));
                mf.write(reinterpret_cast<const char*>(entry.second.data()),
                         static_cast<std::streamsize>(entry.second.size()));
            }
            mf.flush();
            rtOk = mf.good();
        }
    }
    if (rtOk) {
        rtOk = atomicReplaceFile(utf8Path(rtTmpPath), utf8Path(mapPath_));
    }

    // 2. Atomic write of GNU ddrescue-compatible .map text log (<path>.map.tmp -> <path>.map).
    // Skips untouched page ranges in O(1) and emits sector-accurate '+'/'-' runs for Partial blocks.
    const std::string ddTmpPath = ddrescueMapPath_ + ".tmp";
    bool ddOk = false;
    {
        std::ofstream df(utf8Path(ddTmpPath), std::ios::binary | std::ios::out | std::ios::trunc);
        if (df.is_open()) {
            df << "# Byteback Runtime Imaging Mapfile (ddrescue format)\n";
            df << "# current_pos  current_status  current_pass\n";
            df << "0x00000000     ?               1\n";
            df << "#      pos        size  status\n";

            bool hasPending = false;
            uint64_t pendingStart = 0;
            uint64_t pendingEnd = 0;
            char pendingCode = '?';
            char lineBuf[96];

            auto flushPending = [&]() {
                if (!hasPending || pendingEnd <= pendingStart) return;
                std::snprintf(lineBuf, sizeof(lineBuf), "0x%08llX  0x%08llX  %c\n",
                              static_cast<unsigned long long>(pendingStart),
                              static_cast<unsigned long long>(pendingEnd - pendingStart),
                              pendingCode);
                df << lineBuf;
                hasPending = false;
            };

            auto emitRun = [&](uint64_t startByte, uint64_t endByte, char code) {
                endByte = std::min<uint64_t>(endByte, sourceSize_);
                if (startByte >= endByte) return;
                if (hasPending && pendingCode == code && pendingEnd == startByte) {
                    pendingEnd = endByte;
                } else {
                    flushPending();
                    hasPending = true;
                    pendingStart = startByte;
                    pendingEnd = endByte;
                    pendingCode = code;
                }
            };

            uint64_t cursorBlock = 0;
            for (const auto& entry : pagesSnap) {
                const uint64_t pageFirstBlock = entry.first << kPageBits;
                if (pageFirstBlock > cursorBlock) {
                    emitRun(cursorBlock * blockSize_, pageFirstBlock * blockSize_, '?');
                }
                const uint64_t pageLimit = std::min<uint64_t>(
                    totalBlocks_ - pageFirstBlock, static_cast<uint64_t>(kPageSize));
                for (uint64_t j = 0; j < pageLimit; ++j) {
                    const uint64_t blkIdx = pageFirstBlock + j;
                    const uint64_t blkStart = blkIdx * blockSize_;
                    const uint64_t blkLen = std::min<uint64_t>(blockSize_, sourceSize_ - blkStart);
                    const uint64_t blkEnd = blkStart + blkLen;
                    const uint8_t st = entry.second[static_cast<size_t>(j)];
                    if (st == Good) {
                        emitRun(blkStart, blkEnd, '+');
                    } else if (st == Bad) {
                        emitRun(blkStart, blkEnd, '-');
                    } else if (st == Untried) {
                        emitRun(blkStart, blkEnd, '?');
                    } else {
                        // Partial block: emit exact sector-level '+'/'-' ranges.
                        auto it = std::lower_bound(
                            partialsSnap.begin(), partialsSnap.end(), blkIdx,
                            [](const auto& kv, uint64_t key) { return kv.first < key; });
                        if (it != partialsSnap.end() && it->first == blkIdx) {
                            const auto& bm = it->second;
                            const uint32_t nSec = sectorsInBlock(blkIdx, sourceSize_, blockSize_, sectorSize_);
                            for (uint32_t s = 0; s < nSec; ++s) {
                                const uint64_t secStart = blkStart + static_cast<uint64_t>(s) * sectorSize_;
                                const uint64_t secEnd = std::min<uint64_t>(secStart + sectorSize_, blkEnd);
                                const bool secGood = (s >> 3) < bm.size() &&
                                                     ((bm[s >> 3] & static_cast<uint8_t>(1u << (s & 7u))) != 0);
                                emitRun(secStart, secEnd, secGood ? '+' : '-');
                            }
                        } else {
                            emitRun(blkStart, blkEnd, '-');
                        }
                    }
                }
                cursorBlock = pageFirstBlock + pageLimit;
            }
            if (cursorBlock < totalBlocks_) {
                emitRun(cursorBlock * blockSize_, sourceSize_, '?');
            }
            flushPending();
            df.flush();
            ddOk = df.good();
        }
    }
    if (ddOk) {
        (void)atomicReplaceFile(utf8Path(ddTmpPath), utf8Path(ddrescueMapPath_));
    }

    if (rtOk) {
        lastFlushMs_.store(steadyNowMs(), std::memory_order_relaxed);
        uint64_t cur = dirtyBlocksSinceFlush_.load(std::memory_order_acquire);
        while (cur > 0) {
            const uint64_t next = (cur >= snapshotDirty) ? (cur - snapshotDirty) : 0u;
            if (dirtyBlocksSinceFlush_.compare_exchange_weak(
                    cur, next, std::memory_order_acq_rel, std::memory_order_acquire)) {
                break;
            }
        }
    }
    return rtOk;
}

void RuntimeImageVolume::maybeAutoFlush() const {
    const uint64_t dirty = dirtyBlocksSinceFlush_.fetch_add(1u, std::memory_order_acq_rel) + 1u;
    const uint64_t blkThreshold = autoFlushBlocks_.load(std::memory_order_relaxed);
    const uint32_t intervalMs = autoFlushIntervalMs_.load(std::memory_order_relaxed);
    const bool hitBlocks = (blkThreshold > 0 && dirty >= blkThreshold);
    bool hitTime = false;
    if (!hitBlocks && intervalMs > 0 && dirty > 0) {
        const int64_t nowMs = steadyNowMs();
        const int64_t prevMs = lastFlushMs_.load(std::memory_order_relaxed);
        hitTime = (nowMs - prevMs >= static_cast<int64_t>(intervalMs));
    }
    if (hitBlocks || hitTime) {
        (void)flushMap();
    }
}

RuntimeImageVolume::Stats RuntimeImageVolume::stats() const {
    std::shared_lock<std::shared_mutex> rlock(stateMu_);
    return {
        totalBlocks_,
        goodBlocks_,
        badBlocks_,
        cacheHits_.load(std::memory_order_relaxed),
        sourceReads_.load(std::memory_order_relaxed),
        partialBlocks_,
        allocatedStatePages_,
    };
}

void RuntimeImageVolume::readOrCacheBlock(uint64_t blockIdx, uint8_t* outBuf, size_t validLen) const {
    const uint64_t blkOff = blockIdx * blockSize_;

    // Fast path: check cached block state under shared lock only — never blocks
    // behind slow physical source reads happening on other blocks!
    uint8_t st = Untried;
    {
        std::shared_lock<std::shared_mutex> rlock(stateMu_);
        st = getBlockStateLocked(blockIdx);
    }
    if (st == Good || st == Partial) {
        cacheHits_.fetch_add(1u, std::memory_order_relaxed);
        if (readImageAt(blkOff, outBuf, validLen)) {
            return;
        }
    } else if (st == Bad) {
        cacheHits_.fetch_add(1u, std::memory_order_relaxed);
        std::memset(outBuf, 0, validLen);
        return; // known-bad block never re-hammered
    }

    // Slow path: serialize fetches only within this block's stripe bucket.
    std::unique_lock<std::mutex> stripeLock(ioStripes_[static_cast<size_t>(blockIdx % kIoStripes)]);
    {
        std::shared_lock<std::shared_mutex> rlock(stateMu_);
        st = getBlockStateLocked(blockIdx);
    }
    if (st == Good || st == Partial) {
        cacheHits_.fetch_add(1u, std::memory_order_relaxed);
        if (readImageAt(blkOff, outBuf, validLen)) {
            return;
        }
    } else if (st == Bad) {
        cacheHits_.fetch_add(1u, std::memory_order_relaxed);
        std::memset(outBuf, 0, validLen);
        return;
    }

    // Untried: read ONCE from source hardware/image and persist into sparse cache image.
    sourceReads_.fetch_add(1u, std::memory_order_relaxed);
    std::vector<uint8_t> tmp(validLen, 0);
    const auto rr = source_->readBytes(blkOff, static_cast<uint32_t>(validLen), tmp.data());
    uint8_t newState = Bad;
    std::vector<uint8_t> sectorBitmap;

    if (readComplete(rr, validLen)) {
        if (!writeImageAt(blkOff, tmp.data(), validLen)) {
            stripeLock.unlock();
            std::memcpy(outBuf, tmp.data(), validLen);
            return;
        }
        newState = Good;
    } else {
        // Whole-block read failed: binary-bisect down to sectorSize_ so 1 bad sector
        // NEVER poisons its healthy neighbours in the same 64 KiB block!
        const uint32_t numSectors = static_cast<uint32_t>((validLen + sectorSize_ - 1u) / sectorSize_);
        sectorBitmap.assign((numSectors + 7u) / 8u, 0u);
        uint32_t goodSectors = 0;

        struct Span { uint32_t start; uint32_t count; };
        std::vector<Span> stack;
        stack.reserve(32);
        if (numSectors > 1u) {
            const uint32_t mid = numSectors / 2u;
            stack.push_back({mid, numSectors - mid});
            stack.push_back({0u, mid});
        }

        while (!stack.empty()) {
            const Span sp = stack.back();
            stack.pop_back();
            const uint64_t spRelOff = static_cast<uint64_t>(sp.start) * sectorSize_;
            const size_t spBytes = static_cast<size_t>(std::min<uint64_t>(
                static_cast<uint64_t>(sp.count) * sectorSize_, validLen - spRelOff));
            const auto sr = source_->readBytes(blkOff + spRelOff,
                                               static_cast<uint32_t>(spBytes),
                                               tmp.data() + spRelOff);
            if (readComplete(sr, spBytes)) {
                for (uint32_t s = sp.start; s < sp.start + sp.count; ++s) {
                    sectorBitmap[s >> 3] |= static_cast<uint8_t>(1u << (s & 7u));
                }
                goodSectors += sp.count;
            } else if (sp.count > 1u) {
                const uint32_t half = sp.count / 2u;
                stack.push_back({sp.start + half, sp.count - half});
                stack.push_back({sp.start, half});
            } else {
                std::memset(tmp.data() + spRelOff, 0, spBytes);
            }
        }

        if (goodSectors == numSectors && numSectors > 0) {
            if (!writeImageAt(blkOff, tmp.data(), validLen)) {
                stripeLock.unlock();
                std::memcpy(outBuf, tmp.data(), validLen);
                return;
            }
            newState = Good;
        } else if (goodSectors > 0) {
            if (!writeImageAt(blkOff, tmp.data(), validLen)) {
                stripeLock.unlock();
                std::memcpy(outBuf, tmp.data(), validLen);
                return;
            }
            newState = Partial;
        } else {
            std::memset(tmp.data(), 0, validLen);
            newState = Bad;
        }
    }

    {
        std::unique_lock<std::shared_mutex> wlock(stateMu_);
        const uint8_t prev = getBlockStateLocked(blockIdx);
        if (prev != newState) {
            if (prev == Good && goodBlocks_ > 0) --goodBlocks_;
            else if (prev == Bad && badBlocks_ > 0) --badBlocks_;
            else if (prev == Partial && partialBlocks_ > 0) {
                --partialBlocks_;
                partialSectorGood_.erase(blockIdx);
            }
            setBlockStateLocked(blockIdx, newState);
            if (newState == Good) ++goodBlocks_;
            else if (newState == Bad) ++badBlocks_;
            else if (newState == Partial) {
                ++partialBlocks_;
                partialSectorGood_[blockIdx] = std::move(sectorBitmap);
            }
        } else if (newState == Partial) {
            partialSectorGood_[blockIdx] = std::move(sectorBitmap);
        }
    }
    stripeLock.unlock();
    std::memcpy(outBuf, tmp.data(), validLen);
    maybeAutoFlush();
}

std::vector<uint8_t> RuntimeImageVolume::read(size_t offset, size_t length) const {
    return readAt(static_cast<uint64_t>(offset), length);
}

std::vector<uint8_t> RuntimeImageVolume::readAt(uint64_t offset, size_t length) const {
    if (length == 0 || offset >= sourceSize_) return {};
    const size_t want = static_cast<size_t>(std::min<uint64_t>(length, sourceSize_ - offset));
    std::vector<uint8_t> out(want, 0);
    std::vector<uint8_t> blkBuf(blockSize_, 0);

    size_t done = 0;
    while (done < want) {
        const uint64_t cur = offset + done;
        const uint64_t blkIdx = cur / blockSize_;
        const size_t inBlk = static_cast<size_t>(cur % blockSize_);
        const uint64_t blkStart = blkIdx * blockSize_;
        const size_t validBlkLen = static_cast<size_t>(
            std::min<uint64_t>(blockSize_, sourceSize_ - blkStart));
        const size_t take = std::min<size_t>(want - done, validBlkLen - inBlk);
        readOrCacheBlock(blkIdx, blkBuf.data(), validBlkLen);
        std::memcpy(out.data() + done, blkBuf.data() + inBlk, take);
        done += take;
    }
    return out;
}

} // namespace byteback
