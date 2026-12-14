#include "io/runtime_image_volume.h"

#include "recovery/path_util.h"

#include <algorithm>
#include <cstring>
#include <filesystem>
#include <iomanip>
#include <sstream>
#include <stdexcept>

namespace byteback {

namespace {

constexpr char kRtMapMagic[8] = {'B', 'B', 'R', 'T', 'I', 'M', 'G', '1'};

void wrLe32(uint8_t* p, uint32_t v) {
    p[0] = v & 0xFF; p[1] = (v >> 8) & 0xFF;
    p[2] = (v >> 16) & 0xFF; p[3] = (v >> 24) & 0xFF;
}
void wrLe64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFF);
}
uint32_t rdLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
uint64_t rdLe64(const uint8_t* p) {
    return static_cast<uint64_t>(rdLe32(p)) | (static_cast<uint64_t>(rdLe32(p + 4)) << 32);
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
    if ((blockSize_ % 512u) != 0) blockSize_ = ((blockSize_ + 511u) / 512u) * 512u;
    sourceSize_ = source_->getDiskSize();
    if (sourceSize_ == 0) {
        throw std::runtime_error("RuntimeImageVolume: source size is zero");
    }
    const uint64_t numBlocks = (sourceSize_ + blockSize_ - 1) / blockSize_;
    if (numBlocks > (128ull << 20)) {
        throw std::runtime_error("RuntimeImageVolume: bitmap exceeds safety limit");
    }
    bitmap_.assign(static_cast<size_t>(numBlocks), Untried);

    const auto p = utf8Path(destPath_);
    if (!std::filesystem::exists(p)) {
        std::ofstream create(p, std::ios::binary | std::ios::out);
        if (!create.is_open()) {
            throw std::runtime_error("RuntimeImageVolume: cannot create cache image file");
        }
        // Extend sparse file to sourceSize_ cleanly so random seeks work on all filesystems.
        if (sourceSize_ > 0) {
            create.seekp(static_cast<std::streamoff>(sourceSize_ - 1), std::ios::beg);
            char z = 0;
            create.write(&z, 1);
            create.flush();
        }
    }
    imageFile_.open(p, std::ios::binary | std::ios::in | std::ios::out);
    if (!imageFile_.is_open()) {
        throw std::runtime_error("RuntimeImageVolume: cannot open cache image for read/write");
    }
    loadExistingMap();
}

RuntimeImageVolume::~RuntimeImageVolume() {
    (void)flushMap();
}

void RuntimeImageVolume::loadExistingMap() {
    std::ifstream mf(utf8Path(mapPath_), std::ios::binary);
    if (!mf.is_open()) return;
    uint8_t hdr[24]{};
    mf.read(reinterpret_cast<char*>(hdr), sizeof(hdr));
    if (mf.gcount() != sizeof(hdr) || std::memcmp(hdr, kRtMapMagic, 8) != 0) return;
    const uint64_t savedSize = rdLe64(hdr + 8);
    const uint32_t savedBlk = rdLe32(hdr + 16);
    if (savedSize != sourceSize_ || savedBlk != blockSize_) return;
    std::vector<uint8_t> loaded(bitmap_.size(), Untried);
    mf.read(reinterpret_cast<char*>(loaded.data()), static_cast<std::streamsize>(loaded.size()));
    if (static_cast<size_t>(mf.gcount()) != loaded.size()) return;
    bitmap_ = std::move(loaded);
    goodBlocks_ = 0;
    badBlocks_ = 0;
    for (uint8_t s : bitmap_) {
        if (s == Good) ++goodBlocks_;
        else if (s == Bad) ++badBlocks_;
    }
}

bool RuntimeImageVolume::flushMap() const {
    std::lock_guard<std::mutex> lock(mu_);
    if (imageFile_.is_open()) imageFile_.flush();

    uint8_t hdr[24]{};
    std::memcpy(hdr, kRtMapMagic, 8);
    wrLe64(hdr + 8, sourceSize_);
    wrLe32(hdr + 16, blockSize_);
    wrLe32(hdr + 20, 0u);

    std::ofstream mf(utf8Path(mapPath_), std::ios::binary | std::ios::out | std::ios::trunc);
    if (!mf.is_open()) return false;
    mf.write(reinterpret_cast<const char*>(hdr), sizeof(hdr));
    mf.write(reinterpret_cast<const char*>(bitmap_.data()), static_cast<std::streamsize>(bitmap_.size()));
    mf.flush();

    // Also emit standard GNU ddrescue mapfile for interoperability.
    std::ofstream df(utf8Path(ddrescueMapPath_), std::ios::out | std::ios::trunc);
    if (df.is_open()) {
        df << "# Byteback Runtime Imaging Mapfile (ddrescue format)\n";
        df << "0x00000000  ?  1\n";
        size_t i = 0;
        while (i < bitmap_.size()) {
            const uint8_t st = bitmap_[i];
            size_t j = i + 1;
            while (j < bitmap_.size() && bitmap_[j] == st) ++j;
            const uint64_t startByte = static_cast<uint64_t>(i) * blockSize_;
            const uint64_t endByte = std::min<uint64_t>(static_cast<uint64_t>(j) * blockSize_, sourceSize_);
            const char code = (st == Good) ? '+' : (st == Bad ? '-' : '?');
            df << "0x" << std::hex << std::uppercase << std::setw(8) << std::setfill('0') << startByte
               << "  0x" << std::setw(8) << (endByte - startByte) << "  " << code << "\n";
            i = j;
        }
    }
    return mf.good();
}

RuntimeImageVolume::Stats RuntimeImageVolume::stats() const {
    std::lock_guard<std::mutex> lock(mu_);
    return {bitmap_.size(), goodBlocks_, badBlocks_, cacheHits_, sourceReads_};
}

bool RuntimeImageVolume::readOrCacheBlockLocked(uint64_t blockIdx, uint8_t* outBuf, size_t validLen) const {
    const uint64_t blkOff = blockIdx * blockSize_;
    const uint8_t st = bitmap_[static_cast<size_t>(blockIdx)];
    if (st == Good) {
        ++cacheHits_;
        imageFile_.clear();
        imageFile_.seekg(static_cast<std::streamoff>(blkOff), std::ios::beg);
        imageFile_.read(reinterpret_cast<char*>(outBuf), static_cast<std::streamsize>(validLen));
        return static_cast<size_t>(imageFile_.gcount()) == validLen;
    }
    if (st == Bad) {
        ++cacheHits_;
        std::memset(outBuf, 0, validLen);
        return true; // known-bad block never re-hammered
    }

    // Untried: read ONCE from source hardware/image and persist into cache image.
    ++sourceReads_;
    std::vector<uint8_t> tmp(validLen, 0);
    const auto rr = source_->readBytes(blkOff, static_cast<uint32_t>(validLen), tmp.data());
    if (rr.success && rr.bytesRead == validLen) {
        imageFile_.clear();
        imageFile_.seekp(static_cast<std::streamoff>(blkOff), std::ios::beg);
        imageFile_.write(reinterpret_cast<const char*>(tmp.data()), static_cast<std::streamsize>(validLen));
        if (imageFile_.good()) {
            bitmap_[static_cast<size_t>(blockIdx)] = Good;
            ++goodBlocks_;
        }
        std::memcpy(outBuf, tmp.data(), validLen);
        return true;
    }
    bitmap_[static_cast<size_t>(blockIdx)] = Bad;
    ++badBlocks_;
    std::memset(outBuf, 0, validLen);
    return true;
}

std::vector<uint8_t> RuntimeImageVolume::read(size_t offset, size_t length) const {
    if (length == 0 || offset >= sourceSize_) return {};
    const size_t want = static_cast<size_t>(std::min<uint64_t>(length, sourceSize_ - offset));
    std::vector<uint8_t> out(want, 0);
    std::vector<uint8_t> blkBuf(blockSize_, 0);

    std::lock_guard<std::mutex> lock(mu_);
    size_t done = 0;
    while (done < want) {
        const uint64_t cur = static_cast<uint64_t>(offset) + done;
        const uint64_t blkIdx = cur / blockSize_;
        const size_t inBlk = static_cast<size_t>(cur % blockSize_);
        const uint64_t blkStart = blkIdx * blockSize_;
        const size_t validBlkLen = static_cast<size_t>(
            std::min<uint64_t>(blockSize_, sourceSize_ - blkStart));
        const size_t take = std::min<size_t>(want - done, validBlkLen - inBlk);
        readOrCacheBlockLocked(blkIdx, blkBuf.data(), validBlkLen);
        std::memcpy(out.data() + done, blkBuf.data() + inBlk, take);
        done += take;
    }
    return out;
}

} // namespace byteback
