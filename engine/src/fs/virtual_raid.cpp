#include "fs/virtual_raid.h"
#include "fs/raid_layout.h"
#include "io/volume_mapper_win.h"
#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstring>
#include <limits>
#include <string>

namespace byteback {

namespace {

void appendHex(std::string& out, const uint8_t* p, size_t n) {
    static const char kHex[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) {
        out += kHex[p[i] >> 4];
        out += kHex[p[i] & 0xf];
    }
}

// Re-entrant thread-local scratch buffer checkout: avoids per-stripe heap
// allocations while remaining safe across nested VirtualRaid::fromVirtualVolumes
// calls where inner reads execute on the same thread while outer buffers are live.
struct ScratchBuf {
    std::vector<uint8_t> buf;

    explicit ScratchBuf(size_t n) {
        auto& pool = freeList();
        if (!pool.empty()) {
            buf = std::move(pool.back());
            pool.pop_back();
        }
        buf.resize(n);
    }

    ~ScratchBuf() {
        auto& pool = freeList();
        if (pool.size() < 16 && buf.capacity() <= (4u << 20)) {
            pool.push_back(std::move(buf));
        }
    }

    ScratchBuf(const ScratchBuf&) = delete;
    ScratchBuf& operator=(const ScratchBuf&) = delete;

    uint8_t* data() { return buf.data(); }
    const uint8_t* data() const { return buf.data(); }
    size_t size() const { return buf.size(); }
    void zero() {
        if (!buf.empty()) std::memset(buf.data(), 0, buf.size());
    }

private:
    static std::vector<std::vector<uint8_t>>& freeList() {
        static thread_local std::vector<std::vector<uint8_t>> pool;
        return pool;
    }
};

} // namespace

VirtualRaid::VirtualRaid(VirtualRaid&& other) noexcept {
    std::lock_guard<std::mutex> lk(other.stateMu_);
    level_ = other.level_;
    num_disks_ = other.num_disks_;
    disk_size_ = other.disk_size_;
    block_size_ = other.block_size_;
    span_width_ = other.span_width_;
    parity_delay_ = other.parity_delay_;
    reverse_layout_ = other.reverse_layout_;
    ddf_layout_ = other.ddf_layout_;
    data_offset_bytes_ = other.data_offset_bytes_;
    member_data_offsets_ = std::move(other.member_data_offsets_);
    member_data_lengths_ = std::move(other.member_data_lengths_);
    raid5_algorithm_ = other.raid5_algorithm_;
    disk_readers_ = std::move(other.disk_readers_);
    disk_active_ = std::move(other.disk_active_);
    cached_spans_ = std::move(other.cached_spans_);
    other.num_disks_ = 0;
    other.disk_size_ = 0;
}

VirtualRaid& VirtualRaid::operator=(VirtualRaid&& other) noexcept {
    if (this == &other) return *this;
    std::scoped_lock lk(stateMu_, other.stateMu_);
    level_ = other.level_;
    num_disks_ = other.num_disks_;
    disk_size_ = other.disk_size_;
    block_size_ = other.block_size_;
    span_width_ = other.span_width_;
    parity_delay_ = other.parity_delay_;
    reverse_layout_ = other.reverse_layout_;
    ddf_layout_ = other.ddf_layout_;
    data_offset_bytes_ = other.data_offset_bytes_;
    member_data_offsets_ = std::move(other.member_data_offsets_);
    member_data_lengths_ = std::move(other.member_data_lengths_);
    raid5_algorithm_ = other.raid5_algorithm_;
    disk_readers_ = std::move(other.disk_readers_);
    disk_active_ = std::move(other.disk_active_);
    cached_spans_ = std::move(other.cached_spans_);
    other.num_disks_ = 0;
    other.disk_size_ = 0;
    return *this;
}

std::string VirtualRaid::resumeKey() const {
    std::vector<bool> activeSnap;
    {
        std::lock_guard<std::mutex> lk(stateMu_);
        activeSnap = disk_active_;
    }
    std::string k = "raid:lv=";
    k += std::to_string(static_cast<int>(level_));
    k += ":n=";
    k += std::to_string(num_disks_);
    k += ":st=";
    k += std::to_string(block_size_);
    k += ":off=";
    k += std::to_string(data_offset_bytes_);
    k += ":a=";
    k += std::to_string(static_cast<int>(raid5_algorithm_));
    if (parity_delay_ != 1) {
        k += ":pd=";
        k += std::to_string(parity_delay_);
    }
    if (reverse_layout_) k += ":rev=1";
    if (ddf_layout_) k += ":ddf=1";
    k += ":sz=";
    k += std::to_string(capacity());
    k += ":f=";
    for (size_t i = 0; i < activeSnap.size(); ++i) {
        k += activeSnap[i] ? '1' : '0';
    }
    for (const auto& r : disk_readers_) {
        const int idx = r ? r->getDriveIndex() : -2;
        k += ":m";
        k += std::to_string(idx);
        uint8_t head[16] = {};
        if (r && r->isOpen()) {
            (void)r->readBytes(0, 16, head);
        }
        k += "h";
        appendHex(k, head, sizeof(head));
    }
    return k;
}

VirtualRaid::VirtualRaid(RaidLevel level, const std::vector<int>& drive_indices, size_t block_size,
                         uint64_t data_offset_bytes, raid_layout::Raid5Algorithm raid5_algorithm)
    : level_(level), num_disks_(drive_indices.size()), disk_size_(0), block_size_(block_size),
      data_offset_bytes_(data_offset_bytes), raid5_algorithm_(raid5_algorithm) {
    if (num_disks_ < 2) {
        throw std::invalid_argument("RAID requires at least 2 disks.");
    }
    if (level == RaidLevel::RAID5 && num_disks_ < 3) {
        throw std::invalid_argument("RAID 5 requires at least 3 disks.");
    }
    if (level == RaidLevel::RAID4 && num_disks_ < 3) {
        throw std::invalid_argument("RAID 4 requires at least 3 disks.");
    }
    if (level == RaidLevel::RAID6 && num_disks_ < 4) {
        throw std::invalid_argument("RAID 6 requires at least 4 disks.");
    }
    if (level == RaidLevel::RAID10 && (num_disks_ % 2 != 0)) {
        throw std::invalid_argument("RAID 10 requires an even number of disks.");
    }
    if (level == RaidLevel::RAID1E && num_disks_ < 3) {
        throw std::invalid_argument("RAID 1E requires at least 3 disks.");
    }
    if (level == RaidLevel::RAID50 && num_disks_ < 6) {
        throw std::invalid_argument("RAID 50 requires at least 6 disks.");
    }
    if (level == RaidLevel::RAID60 && num_disks_ < 8) {
        throw std::invalid_argument("RAID 60 requires at least 8 disks.");
    }
    if (level == RaidLevel::RAID5E && num_disks_ < 4) {
        throw std::invalid_argument("RAID 5E requires at least 4 disks.");
    }

    std::vector<std::shared_ptr<DiskReader>> members;
    members.reserve(drive_indices.size());
    for (int idx : drive_indices) {
        auto reader = std::make_shared<DiskReader>();
        if (!reader->openDrive(idx)) {
            throw std::runtime_error("Failed to open physical drive for RAID.");
        }
        members.push_back(std::move(reader));
    }
    initFromMembers(std::move(members));
}

VirtualRaid::VirtualRaid(RaidLevel level, std::vector<std::shared_ptr<DiskReader>> members, size_t block_size,
                         uint64_t data_offset_bytes, raid_layout::Raid5Algorithm raid5_algorithm,
                         std::vector<uint64_t> member_data_offsets,
                         std::vector<uint64_t> member_data_lengths)
    : level_(level), num_disks_(members.size()), disk_size_(0), block_size_(block_size),
      data_offset_bytes_(data_offset_bytes), member_data_offsets_(std::move(member_data_offsets)),
      member_data_lengths_(std::move(member_data_lengths)),
      raid5_algorithm_(raid5_algorithm) {
    if (num_disks_ < 2 && level != RaidLevel::JBOD) throw std::invalid_argument("RAID requires at least 2 disks.");
    if (num_disks_ == 0) throw std::invalid_argument("RAID requires at least 1 disk.");
    initFromMembers(std::move(members));
}

VirtualRaid VirtualRaid::fromImages(RaidLevel level, std::vector<std::vector<uint8_t>> images, size_t block_size,
                                    uint64_t data_offset_bytes, raid_layout::Raid5Algorithm raid5_algorithm) {
    std::vector<std::shared_ptr<DiskReader>> members;
    members.reserve(images.size());
    for (auto& img : images) {
        auto reader = std::make_shared<DiskReader>();
        reader->attachMemoryVolume(std::move(img));
        members.push_back(std::move(reader));
    }
    return VirtualRaid(level, std::move(members), block_size, data_offset_bytes, raid5_algorithm);
}

VirtualRaid VirtualRaid::fromEvidencePaths(RaidLevel level, const std::vector<std::string>& paths,
                                           size_t block_size, uint64_t data_offset_bytes,
                                           raid_layout::Raid5Algorithm raid5_algorithm) {
    const size_t n = paths.size();
    if (n < 2 || n > 64) throw std::invalid_argument("RAID requires 2..64 member images.");
    if (level == RaidLevel::RAID5 && n < 3) throw std::invalid_argument("RAID 5 requires at least 3 disks.");
    if (level == RaidLevel::RAID4 && n < 3) throw std::invalid_argument("RAID 4 requires at least 3 disks.");
    if (level == RaidLevel::RAID6 && n < 4) throw std::invalid_argument("RAID 6 requires at least 4 disks.");
    if (level == RaidLevel::RAID10 && (n % 2 != 0)) {
        throw std::invalid_argument("RAID 10 requires an even number of disks.");
    }
    if (level == RaidLevel::RAID1E && n < 3) {
        throw std::invalid_argument("RAID 1E requires at least 3 disks.");
    }
    if (level == RaidLevel::RAID50 && n < 6) {
        throw std::invalid_argument("RAID 50 requires at least 6 disks.");
    }
    if (level == RaidLevel::RAID60 && n < 8) {
        throw std::invalid_argument("RAID 60 requires at least 8 disks.");
    }
    if (level == RaidLevel::RAID5E && n < 4) {
        throw std::invalid_argument("RAID 5E requires at least 4 disks.");
    }
    auto isMissingSlot = [](const std::string& s) {
        std::string lo;
        lo.reserve(s.size());
        for (unsigned char c : s) lo.push_back(static_cast<char>(std::tolower(c)));
        return lo == "missing" || lo == "fail" || lo == "offline";
    };
    std::vector<std::shared_ptr<DiskReader>> members(n);
    std::vector<size_t> missingIndices;
    uint64_t siblingSize = 0;
    uint32_t siblingSector = 512;
    for (size_t i = 0; i < n; ++i) {
        const auto& p = paths[i];
        if (isMissingSlot(p)) {
            missingIndices.push_back(i);
            continue;
        }
        if (!isEvidenceImagePath(p)) throw std::invalid_argument("invalid RAID member image path");
        auto reader = std::make_shared<DiskReader>();
        std::string err;
        if (!reader->attachEvidenceImage(p, &err)) {
            throw std::runtime_error(err.empty() ? "Failed to open RAID member image" : err);
        }
        siblingSize = (siblingSize == 0) ? reader->getDiskSize() : std::min(siblingSize, reader->getDiskSize());
        if (reader->getSectorSize() != 0) siblingSector = reader->getSectorSize();
        members[i] = std::move(reader);
    }
    if (!missingIndices.empty()) {
        if (siblingSize == 0) throw std::invalid_argument("Degraded RAID requires at least one readable member.");
        if (level == RaidLevel::RAID0 || level == RaidLevel::JBOD) {
            throw std::invalid_argument("RAID 0 / JBOD cannot operate with missing disks.");
        }
        if ((level == RaidLevel::RAID5 || level == RaidLevel::RAID4) && missingIndices.size() > 1) {
            throw std::invalid_argument("RAID 4/5 tolerates at most 1 missing disk.");
        }
        if (level == RaidLevel::RAID6 && missingIndices.size() > 2) {
            throw std::invalid_argument("RAID 6 tolerates at most 2 missing disks.");
        }
        if (level == RaidLevel::RAID1 && missingIndices.size() >= n) {
            throw std::invalid_argument("RAID 1 requires at least 1 healthy disk.");
        }
        for (size_t idx : missingIndices) {
            auto dummy = std::make_shared<DiskReader>();
            dummy->attachZeroVolume(siblingSize, siblingSector);
            members[idx] = std::move(dummy);
        }
    }
    VirtualRaid raid(level, std::move(members), block_size, data_offset_bytes, raid5_algorithm);
    for (size_t idx : missingIndices) {
        raid.fail_disk(idx);
    }
    return raid;
}

std::shared_ptr<VirtualRaid> VirtualRaid::fromVirtualVolumes(
    RaidLevel level, std::vector<std::shared_ptr<VirtualVolume>> layers,
    size_t block_size, uint64_t data_offset_bytes,
    raid_layout::Raid5Algorithm raid5_algorithm) {
    std::vector<std::shared_ptr<DiskReader>> members;
    members.reserve(layers.size());
    for (auto& v : layers) {
        if (!v) throw std::invalid_argument("null virtual volume member in layered RAID");
        auto r = std::make_shared<DiskReader>();
        r->setRaidBackend(std::move(v));
        members.push_back(std::move(r));
    }
    return std::make_shared<VirtualRaid>(level, std::move(members), block_size, data_offset_bytes, raid5_algorithm);
}

size_t VirtualRaid::resolvedSpanWidth(bool isRaid60) const {
    const size_t minSpan = isRaid60 ? 4u : 3u;
    if (span_width_ > 0) {
        if (span_width_ >= minSpan && num_disks_ >= span_width_ * 2 && (num_disks_ % span_width_) == 0) {
            return span_width_;
        }
        return 0; // explicit span width does not evenly divide member count
    }
    if (num_disks_ % 2 == 0 && (num_disks_ / 2) >= minSpan) return num_disks_ / 2;
    for (size_t w = minSpan; w * 2 <= num_disks_; ++w) {
        if (num_disks_ % w == 0) return w;
    }
    return 0; // non-divisible member count (e.g. 7 for RAID50 or 9 for RAID60)
}

void VirtualRaid::setSpanWidth(size_t spanWidth) {
    std::lock_guard<std::mutex> lk(stateMu_);
    span_width_ = spanWidth;
    if (level_ == RaidLevel::RAID50 || level_ == RaidLevel::RAID60) {
        const bool is60 = (level_ == RaidLevel::RAID60);
        if (resolvedSpanWidth(is60) == 0) {
            throw std::invalid_argument("RAID 50/60 span width must evenly divide disk count.");
        }
        rebuildSpansUnlocked();
    }
}

void VirtualRaid::setParityDelay(size_t delay) {
    if (delay == 0 || delay > 256) {
        throw std::invalid_argument("RAID parity delay must be between 1 and 256.");
    }
    std::lock_guard<std::mutex> lk(stateMu_);
    parity_delay_ = delay;
    if (level_ == RaidLevel::RAID50 || level_ == RaidLevel::RAID60) {
        rebuildSpansUnlocked();
    }
}

void VirtualRaid::setReverseLayout(bool reverse) {
    std::lock_guard<std::mutex> lk(stateMu_);
    reverse_layout_ = reverse;
    if (level_ == RaidLevel::RAID50 || level_ == RaidLevel::RAID60) {
        rebuildSpansUnlocked();
    }
}

void VirtualRaid::setDdfLayout(bool ddf) {
    std::lock_guard<std::mutex> lk(stateMu_);
    ddf_layout_ = ddf;
    if (level_ == RaidLevel::RAID50 || level_ == RaidLevel::RAID60) {
        rebuildSpansUnlocked();
    }
}

void VirtualRaid::rebuildSpansUnlocked() const {
    cached_spans_.clear();
    if (level_ != RaidLevel::RAID50 && level_ != RaidLevel::RAID60) return;
    const bool isRaid60 = (level_ == RaidLevel::RAID60);
    const size_t w = resolvedSpanWidth(isRaid60);
    if (w == 0 || (num_disks_ % w) != 0) return;
    const size_t numSpans = num_disks_ / w;
    cached_spans_.reserve(numSpans);
    for (size_t s = 0; s < numSpans; ++s) {
        std::vector<std::shared_ptr<DiskReader>> subMembers;
        std::vector<uint64_t> subOffsets;
        std::vector<uint64_t> subLengths;
        subMembers.reserve(w);
        const bool hasOffs = (member_data_offsets_.size() == num_disks_);
        const bool hasLens = (member_data_lengths_.size() == num_disks_);
        if (hasOffs) subOffsets.reserve(w);
        if (hasLens) subLengths.reserve(w);
        for (size_t d = 0; d < w; ++d) {
            subMembers.push_back(disk_readers_[s * w + d]);
            if (hasOffs) subOffsets.push_back(member_data_offsets_[s * w + d]);
            if (hasLens) subLengths.push_back(member_data_lengths_[s * w + d]);
        }
        auto sub = std::make_shared<VirtualRaid>(
            isRaid60 ? RaidLevel::RAID6 : RaidLevel::RAID5,
            std::move(subMembers), block_size_, data_offset_bytes_, raid5_algorithm_,
            std::move(subOffsets), std::move(subLengths));
        sub->setParityDelay(parity_delay_);
        sub->setReverseLayout(reverse_layout_);
        sub->setDdfLayout(ddf_layout_);
        for (size_t d = 0; d < w; ++d) {
            if (!disk_active_[s * w + d]) sub->fail_disk(d);
        }
        cached_spans_.push_back(std::move(sub));
    }
}

void VirtualRaid::initFromMembers(std::vector<std::shared_ptr<DiskReader>> members) {
    num_disks_ = members.size();
    disk_active_.assign(num_disks_, true);
    disk_readers_ = std::move(members);
    disk_size_ = 0;
    for (const auto& reader : disk_readers_) {
        if (!reader || !reader->isOpen()) {
            throw std::runtime_error("RAID member reader is not open.");
        }
        uint64_t memberSize = reader->getDiskSize();
        if (memberSize == 0) throw std::runtime_error("RAID member disk has zero size.");
        disk_size_ = (disk_size_ == 0) ? memberSize : std::min<uint64_t>(disk_size_, memberSize);
    }
    if (!member_data_offsets_.empty() && member_data_offsets_.size() != num_disks_) {
        throw std::invalid_argument("RAID member data offsets must match disk count.");
    }
    if (!member_data_lengths_.empty() && member_data_lengths_.size() != num_disks_) {
        throw std::invalid_argument("RAID member data lengths must match disk count.");
    }
    if (member_data_offsets_.size() == num_disks_) {
        for (size_t i = 0; i < num_disks_; ++i) {
            const uint64_t sz = disk_readers_[i]->getDiskSize();
            if (member_data_offsets_[i] >= sz) {
                throw std::invalid_argument("RAID data offset exceeds member size.");
            }
            if (i < member_data_lengths_.size() && member_data_lengths_[i] > 0 &&
                member_data_offsets_[i] + member_data_lengths_[i] > sz) {
                throw std::invalid_argument("RAID member extent exceeds member size.");
            }
        }
    } else if (data_offset_bytes_ >= disk_size_) {
        throw std::invalid_argument("RAID data offset exceeds member size.");
    }
    if (block_size_ == 0 && level_ != RaidLevel::RAID1 && level_ != RaidLevel::JBOD) {
        throw std::invalid_argument("RAID stripe size required");
    }
    if (level_ == RaidLevel::RAID50 || level_ == RaidLevel::RAID60) {
        const bool is60 = (level_ == RaidLevel::RAID60);
        if (resolvedSpanWidth(is60) == 0) {
            throw std::invalid_argument("RAID 50/60 requires a member count evenly divisible into valid parity spans.");
        }
        std::lock_guard<std::mutex> lk(stateMu_);
        rebuildSpansUnlocked();
    }
}

void VirtualRaid::write(size_t, const std::vector<uint8_t>&) {
    throw std::runtime_error("Write unsupported on physical RAID mode (forensic read-only).");
}

uint64_t VirtualRaid::memberBase(size_t disk_idx) const {
    if (member_data_offsets_.size() == num_disks_ && disk_idx < num_disks_)
        return member_data_offsets_[disk_idx];
    return data_offset_bytes_;
}

uint64_t VirtualRaid::memberPayloadBytes() const {
    if (member_data_offsets_.size() == num_disks_ || !member_data_lengths_.empty()) {
        uint64_t payload = (std::numeric_limits<uint64_t>::max)();
        for (size_t i = 0; i < num_disks_; ++i) {
            payload = std::min(payload, memberExtentBytes(i));
        }
        return payload == (std::numeric_limits<uint64_t>::max)() ? 0 : payload;
    }
    return disk_size_ > data_offset_bytes_ ? disk_size_ - data_offset_bytes_ : 0;
}

uint64_t VirtualRaid::memberExtentBytes(size_t disk_idx) const {
    if (disk_idx >= num_disks_ || !disk_readers_[disk_idx]) return 0;
    const uint64_t sz = disk_readers_[disk_idx]->getDiskSize();
    const uint64_t off = memberBase(disk_idx);
    uint64_t n = sz > off ? sz - off : 0;
    if (disk_idx < member_data_lengths_.size() && member_data_lengths_[disk_idx] > 0)
        n = std::min(n, member_data_lengths_[disk_idx]);
    return n;
}

uint64_t VirtualRaid::capacity() const {
    if (level_ == RaidLevel::JBOD) {
        uint64_t cap = 0;
        for (size_t i = 0; i < num_disks_; ++i) cap += memberExtentBytes(i);
        return cap;
    }
    // Block-floored usable extent per member: a striped array never exposes
    // the tail of a partial last block — real controllers report floored
    // capacity and the dead zone is unreachable (reads throw honestly).
    // RAID1 is a mirror of the payload, not stripe-floored.
    const uint64_t payload = memberPayloadBytes();
    if (level_ == RaidLevel::RAID1) return payload;
    if (block_size_ == 0) return 0;
    const uint64_t usable = (payload / block_size_) * block_size_;
    switch (level_) {
        case RaidLevel::RAID0: return usable * num_disks_;
        case RaidLevel::RAID1: return payload;
        case RaidLevel::RAID4:
        case RaidLevel::RAID5: return usable * (num_disks_ - 1);
        case RaidLevel::RAID6: return usable * (num_disks_ - 2);
        case RaidLevel::RAID10: return usable * (num_disks_ / 2);
        case RaidLevel::JBOD: return 0;
        case RaidLevel::RAID1E: return (((payload / block_size_) * num_disks_) / 2) * block_size_;
        case RaidLevel::RAID50: {
            const size_t w = resolvedSpanWidth(false);
            const size_t spans = (w > 0) ? (num_disks_ / w) : 0;
            return usable * spans * (w > 1 ? (w - 1) : 0);
        }
        case RaidLevel::RAID60: {
            const size_t w = resolvedSpanWidth(true);
            const size_t spans = (w > 0) ? (num_disks_ / w) : 0;
            return usable * spans * (w > 2 ? (w - 2) : 0);
        }
        case RaidLevel::RAID5E: return usable * (num_disks_ > 2 ? (num_disks_ - 2) : 0);
    }
    return 0;
}

bool VirtualRaid::readMemberAligned(size_t disk_idx, uint64_t offset, size_t length, uint8_t* out) const {
    if (disk_idx >= num_disks_ || !disk_readers_[disk_idx]->isOpen()) return false;
    if (data_offset_bytes_ > (std::numeric_limits<uint64_t>::max)() - offset) {
        std::memset(out, 0, length);
        return false;
    }
    const uint64_t base = memberBase(disk_idx);
    if (base > (std::numeric_limits<uint64_t>::max)() - offset) {
        std::memset(out, 0, length);
        return false;
    }
    offset += base;

    uint32_t sectorSize = disk_readers_[disk_idx]->getSectorSize();
    if (sectorSize == 0) sectorSize = 512;

    uint64_t alignedStart = (offset / sectorSize) * sectorSize;
    uint64_t end = offset + length;
    uint64_t alignedEnd = ((end + sectorSize - 1) / sectorSize) * sectorSize;
    uint32_t alignedLen = static_cast<uint32_t>(alignedEnd - alignedStart);

    // Re-entrant thread-local scratch buffer so nested VirtualRaid reads never
    // alias or invalidate outer buffers.
    ScratchBuf scratch(alignedLen);

    auto res = disk_readers_[disk_idx]->readSectors(alignedStart, alignedLen, scratch.data());
    if (!res.success || res.bytesRead < length + (offset - alignedStart)) {
        // Forensic rule: a bad sector yields zeros, it never aborts the
        // reconstruction — an uncorrectable region must not take the whole
        // array read down with it.
        std::memset(out, 0, length);
        return false;
    }
    std::memcpy(out, scratch.data() + (offset - alignedStart), length);
    return true;
}

std::vector<uint8_t> VirtualRaid::read(size_t offset, size_t length) const {
    if (length == 0) return std::vector<uint8_t>();
    // Uniform capacity guard: RAID5/6/10 used to return silent zeros for
    // out-of-capacity reads (members zero-fill on I/O failure and parity
    // reconstruction then throws — or worse, RAID6 "succeeds" with a
    // zero-filled buffer). Reject up front, overflow-safe.
    const uint64_t cap = capacity();
    if (offset > cap || length > cap - offset) {
        throw std::out_of_range("Read exceeds RAID capacity");
    }
    switch (level_) {
        case RaidLevel::RAID0: return read_raid0(offset, length);
        case RaidLevel::RAID1: return read_raid1(offset, length);
        case RaidLevel::RAID4: return read_raid4(offset, length);
        case RaidLevel::RAID5: return read_raid5(offset, length);
        case RaidLevel::RAID6: return read_raid6(offset, length);
        case RaidLevel::RAID10: return read_raid10(offset, length);
        case RaidLevel::JBOD: return read_jbod(offset, length);
        case RaidLevel::RAID1E: return read_raid1e(offset, length);
        case RaidLevel::RAID50: return read_raid50_or_60(offset, length, false);
        case RaidLevel::RAID60: return read_raid50_or_60(offset, length, true);
        case RaidLevel::RAID5E: return read_raid5e(offset, length);
    }
    return std::vector<uint8_t>();
}

void VirtualRaid::fail_disk(size_t disk_index) {
    if (disk_index >= num_disks_) throw std::out_of_range("Invalid disk index");
    std::lock_guard<std::mutex> lk(stateMu_);
    disk_active_[disk_index] = false;
    if (level_ == RaidLevel::RAID50 || level_ == RaidLevel::RAID60) {
        rebuildSpansUnlocked();
    }
}

bool VirtualRaid::is_disk_active(size_t disk_index) const {
    std::lock_guard<std::mutex> lk(stateMu_);
    return disk_index < disk_active_.size() && disk_active_[disk_index];
}

void VirtualRaid::reconstruct_disk(size_t disk_index) {
    if (disk_index >= num_disks_) throw std::out_of_range("Invalid disk index");
    {
        std::lock_guard<std::mutex> lk(stateMu_);
        if (disk_active_[disk_index]) return;
    }
    // In-place reconstruction would require writing to physical media, which
    // this tool never does. Redundancy is applied transparently during read()
    // instead: mark the disk failed and reads will go through parity/mirrors.
    throw std::runtime_error("In-place reconstruction disabled (forensic read-only mode); redundancy is applied on read");
}

std::vector<uint8_t> VirtualRaid::read_raid0(size_t offset, size_t length) const {
    std::vector<bool> active;
    bool reverseLayout = false;
    {
        std::lock_guard<std::mutex> lk(stateMu_);
        active = disk_active_;
        reverseLayout = reverse_layout_;
    }
    std::vector<uint8_t> result(length);
    size_t res_idx = 0;
    while (res_idx < length) {
        size_t block_index = offset / block_size_;
        size_t offset_in_block = offset % block_size_;
        size_t raw_slot = block_index % num_disks_;
        size_t disk_idx = reverseLayout ? (num_disks_ - 1 - raw_slot) : raw_slot;
        size_t block_on_disk = block_index / num_disks_;
        uint64_t disk_offset = static_cast<uint64_t>(block_on_disk) * block_size_ + offset_in_block;

        size_t read_len = std::min<size_t>(length - res_idx, block_size_ - offset_in_block);
        // Bounds-check the bytes actually requested, not the rest of the
        // block: when a member's size is not a multiple of block_size_, the
        // old full-block check rejected reads of valid tail bytes (last
        // member sector is not the last stripe byte).
        if (disk_offset + read_len > memberPayloadBytes()) {
            throw std::out_of_range("Read exceeds RAID capacity");
        }

        if (!active[disk_idx] ||
            !readMemberAligned(disk_idx, disk_offset, read_len, &result[res_idx])) {
            throw std::runtime_error("RAID 0 read failed: member unreadable");
        }

        res_idx += read_len;
        offset += read_len;
    }
    return result;
}

std::vector<uint8_t> VirtualRaid::read_raid1(size_t offset, size_t length) const {
    const uint64_t payload = memberPayloadBytes();
    if (offset > payload || length > payload - offset) {
        throw std::out_of_range("Read exceeds RAID capacity");
    }
    std::vector<bool> active;
    {
        std::lock_guard<std::mutex> lk(stateMu_);
        active = disk_active_;
    }
    for (size_t i = 0; i < num_disks_; ++i) {
        if (active[i]) {
            std::vector<uint8_t> result(length);
            if (readMemberAligned(i, offset, length, result.data())) return result;
            // Read failed (bad sectors) — fall through and try the next mirror.
        }
    }
    throw std::runtime_error("No readable mirror available in RAID 1");
}

std::vector<uint8_t> VirtualRaid::read_raid4(size_t offset, size_t length) const {
    if (num_disks_ < 3) throw std::runtime_error("RAID 4 requires at least 3 disks");
    std::vector<bool> active;
    bool reverseLayout = false;
    {
        std::lock_guard<std::mutex> lk(stateMu_);
        active = disk_active_;
        reverseLayout = reverse_layout_;
    }
    const size_t data_disks = num_disks_ - 1;
    // Standard RAID-4 puts dedicated parity on the last disk (N-1); reverse layout places parity on disk 0.
    const size_t parity_disk = reverseLayout ? 0u : (num_disks_ - 1);
    std::vector<uint8_t> result(length);
    size_t res_idx = 0;
    while (res_idx < length) {
        const size_t logical_block_index = offset / block_size_;
        const size_t offset_in_block = offset % block_size_;
        const size_t stripe_index = logical_block_index / data_disks;
        size_t block_in_stripe = logical_block_index % data_disks;
        if (reverseLayout) block_in_stripe = (data_disks - 1) - block_in_stripe;
        const size_t data_disk = (block_in_stripe < parity_disk) ? block_in_stripe : (block_in_stripe + 1);

        const uint64_t disk_offset = static_cast<uint64_t>(stripe_index) * block_size_ + offset_in_block;
        const size_t read_len = std::min<size_t>(length - res_idx, block_size_ - offset_in_block);

        const bool dataOk = active[data_disk] &&
            readMemberAligned(data_disk, disk_offset, read_len, &result[res_idx]);
        if (!dataOk) {
            ScratchBuf reconstructed(block_size_);
            ScratchBuf temp(block_size_);
            reconstructed.zero();
            for (size_t i = 0; i < num_disks_; ++i) {
                if (i == data_disk) continue;
                if (!active[i] ||
                    !readMemberAligned(i, static_cast<uint64_t>(stripe_index) * block_size_, block_size_, temp.data())) {
                    throw std::runtime_error("RAID 4 read failed: multiple disks unreadable");
                }
                raid6_math::xorRegion(reconstructed.data(), temp.data(), block_size_);
            }
            std::memcpy(&result[res_idx], reconstructed.data() + offset_in_block, read_len);
        }
        res_idx += read_len;
        offset += read_len;
    }
    return result;
}

std::vector<uint8_t> VirtualRaid::read_raid5(size_t offset, size_t length) const {
    std::vector<bool> active;
    bool reverseLayout = false;
    size_t parityDelay = 1;
    {
        std::lock_guard<std::mutex> lk(stateMu_);
        active = disk_active_;
        reverseLayout = reverse_layout_;
        parityDelay = parity_delay_;
    }
    std::vector<uint8_t> result(length);
    size_t res_idx = 0;
    while (res_idx < length) {
        size_t logical_block_index = offset / block_size_;
        size_t offset_in_block = offset % block_size_;

        size_t stripe_index = logical_block_index / (num_disks_ - 1);
        size_t block_in_stripe = logical_block_index % (num_disks_ - 1);
        if (reverseLayout) block_in_stripe = (num_disks_ - 2) - block_in_stripe;
        const size_t rot_stripe = stripe_index / parityDelay;

        // Placement lives in raid_layout.cpp (left-asym default, left-sym mdadm).
        size_t data_disk = raid_layout::raid5DataDisk(rot_stripe, static_cast<uint32_t>(block_in_stripe),
                                                     static_cast<uint32_t>(num_disks_), raid5_algorithm_);

        uint64_t disk_offset = static_cast<uint64_t>(stripe_index) * block_size_ + offset_in_block;
        size_t read_len = std::min<size_t>(length - res_idx, block_size_ - offset_in_block);

        const bool dataOk = active[data_disk] &&
            readMemberAligned(data_disk, disk_offset, read_len, &result[res_idx]);
        if (!dataOk) {
            // XOR-reconstruct: D_failed = P XOR (all other data blocks).
            ScratchBuf reconstructed(block_size_);
            ScratchBuf temp(block_size_);
            reconstructed.zero();
            for (size_t i = 0; i < num_disks_; ++i) {
                if (i == data_disk) continue;
                if (!active[i] ||
                    !readMemberAligned(i, static_cast<uint64_t>(stripe_index) * block_size_, block_size_, temp.data())) {
                    throw std::runtime_error("RAID 5 read failed: multiple disks unreadable");
                }
                raid6_math::xorRegion(reconstructed.data(), temp.data(), block_size_);
            }
            std::memcpy(&result[res_idx], reconstructed.data() + offset_in_block, read_len);
        }

        res_idx += read_len;
        offset += read_len;
    }
    return result;
}

std::vector<uint8_t> VirtualRaid::read_raid6(size_t offset, size_t length) const {
    std::vector<bool> active;
    bool ddfLayout = false;
    bool reverseLayout = false;
    size_t parityDelay = 1;
    {
        std::lock_guard<std::mutex> lk(stateMu_);
        active = disk_active_;
        ddfLayout = ddf_layout_;
        reverseLayout = reverse_layout_;
        parityDelay = parity_delay_;
    }
    std::vector<uint8_t> result(length);
    size_t res_idx = 0;

    while (res_idx < length) {
        size_t logical_block_index = offset / block_size_;
        size_t offset_in_block = offset % block_size_;

        size_t stripe_index = logical_block_index / (num_disks_ - 2);
        size_t block_in_stripe = logical_block_index % (num_disks_ - 2);
        if (reverseLayout) block_in_stripe = (num_disks_ - 3) - block_in_stripe;
        const size_t rot_stripe = stripe_index / parityDelay;

        raid_layout::Raid6Map pq = raid_layout::raid6Disks(rot_stripe, static_cast<uint32_t>(num_disks_), raid5_algorithm_);
        size_t p_disk = pq.pDisk;
        size_t q_disk = pq.qDisk;

        size_t data_disk = raid_layout::raid6DataDisk(rot_stripe, static_cast<uint32_t>(block_in_stripe),
                                                      static_cast<uint32_t>(num_disks_), raid5_algorithm_);

        uint64_t stripe_base = static_cast<uint64_t>(stripe_index) * block_size_;
        size_t read_len = std::min<size_t>(length - res_idx, block_size_ - offset_in_block);

        if (active[data_disk] &&
            readMemberAligned(data_disk, stripe_base + offset_in_block, read_len, &result[res_idx])) {
            // Direct data hit.
        } else {
            // Count failed *data* disks in this stripe (P/Q loss alone does
            // not affect reads). Treat I/O failure on data_disk as a fail.
            size_t failedData = 0;
            size_t failed[2] = {0, 0};
            for (size_t i = 0; i < num_disks_; ++i) {
                if (i == p_disk || i == q_disk) continue;
                if (!active[i] || i == data_disk) {
                    if (failedData < 2) failed[failedData] = i;
                    failedData++;
                }
            }

            auto slotOf = [&](size_t disk) -> int {
                return static_cast<int>(raid_layout::raid6QSlot(
                    rot_stripe, static_cast<uint32_t>(disk), static_cast<uint32_t>(num_disks_),
                    raid5_algorithm_, ddfLayout));
            };

            if (failedData == 1) {
                // Single failure: D = P XOR (other data blocks) — or, when P is
                // unavailable, D = Q' / g^slot via SIMD GF(2^8) scaling.
                ScratchBuf acc(block_size_);
                ScratchBuf temp(block_size_);
                acc.zero();
                bool pOk = active[p_disk] &&
                    readMemberAligned(p_disk, stripe_base, block_size_, acc.data());
                bool escalatedToTwo = false;
                if (pOk) {
                    for (size_t i = 0; i < num_disks_; ++i) {
                        if (i == p_disk || i == q_disk || i == failed[0] || !active[i]) continue;
                        if (!readMemberAligned(i, stripe_base, block_size_, temp.data())) {
                            failed[1] = i;
                            failedData = 2;
                            escalatedToTwo = true;
                            break;
                        }
                        raid6_math::xorRegion(acc.data(), temp.data(), block_size_);
                    }
                } else if (active[q_disk] &&
                           readMemberAligned(q_disk, stripe_base, block_size_, acc.data())) {
                    for (size_t i = 0; i < num_disks_; ++i) {
                        if (i == p_disk || i == q_disk || i == failed[0] || !active[i]) continue;
                        if (!readMemberAligned(i, stripe_base, block_size_, temp.data())) {
                            throw std::runtime_error("RAID 6 read failed: member unreadable during reconstruction");
                        }
                        const uint8_t coeff = raid6_math::gfPow(slotOf(i));
                        raid6_math::gfMulXorRegion(acc.data(), temp.data(), coeff, block_size_);
                    }
                    const uint8_t invGf = raid6_math::gfDiv(1, raid6_math::gfPow(slotOf(failed[0])));
                    raid6_math::gfMulRegion(acc.data(), acc.data(), invGf, block_size_);
                } else {
                    throw std::runtime_error("RAID 6: data block and both parities failed");
                }
                if (!escalatedToTwo) {
                    std::memcpy(&result[res_idx], acc.data() + offset_in_block, read_len);
                }
            }
            if (failedData == 2) {
                // Two failures: solve the 2-unknown GF(2^8) linear system via SIMD regions:
                //   P' = X_i XOR X_j
                //   Q' = X_i*g^i XOR X_j*g^j
                //   X_i = (g^j / (g^i XOR g^j))*P' XOR (1 / (g^i XOR g^j))*Q'
                //   X_j = P' XOR X_i
                const int si = slotOf(failed[0]);
                const int sj = slotOf(failed[1]);

                ScratchBuf pAcc(block_size_);
                ScratchBuf qAcc(block_size_);
                ScratchBuf temp(block_size_);
                pAcc.zero();
                qAcc.zero();
                if (!active[p_disk] || !active[q_disk]) {
                    throw std::runtime_error("RAID 6: too many failures (P or Q also lost)");
                }
                if (!readMemberAligned(p_disk, stripe_base, block_size_, pAcc.data()) ||
                    !readMemberAligned(q_disk, stripe_base, block_size_, qAcc.data())) {
                    throw std::runtime_error("RAID 6 read failed: parity unreadable during reconstruction");
                }
                for (size_t i = 0; i < num_disks_; ++i) {
                    if (i == p_disk || i == q_disk || i == failed[0] || i == failed[1] || !active[i]) continue;
                    if (!readMemberAligned(i, stripe_base, block_size_, temp.data())) {
                        throw std::runtime_error("RAID 6 read failed: member unreadable during reconstruction");
                    }
                    const uint8_t coeff = raid6_math::gfPow(slotOf(i));
                    raid6_math::xorRegion(pAcc.data(), temp.data(), block_size_);
                    raid6_math::gfMulXorRegion(qAcc.data(), temp.data(), coeff, block_size_);
                }
                const uint8_t gi = raid6_math::gfPow(si);
                const uint8_t gj = raid6_math::gfPow(sj);
                const uint8_t denom = static_cast<uint8_t>(gi ^ gj);
                if (denom == 0) throw std::runtime_error("RAID 6: degenerate GF system");

                const uint8_t invDenom = raid6_math::gfDiv(1, denom);
                const uint8_t pCoeff = raid6_math::gfMul(gj, invDenom);
                ScratchBuf xi(block_size_);
                raid6_math::gfMulRegion(xi.data(), pAcc.data(), pCoeff, block_size_);
                raid6_math::gfMulXorRegion(xi.data(), qAcc.data(), invDenom, block_size_);
                if (failed[0] == data_disk) {
                    std::memcpy(&result[res_idx], xi.data() + offset_in_block, read_len);
                } else {
                    raid6_math::xorRegion(pAcc.data(), xi.data(), block_size_);
                    std::memcpy(&result[res_idx], pAcc.data() + offset_in_block, read_len);
                }
            } else if (failedData > 2) {
                throw std::runtime_error("RAID 6 read failed: >2 data disks failed");
            }
        }

        res_idx += read_len;
        offset += read_len;
    }
    return result;
}

std::vector<uint8_t> VirtualRaid::read_raid10(size_t offset, size_t length) const {
    std::vector<bool> active;
    {
        std::lock_guard<std::mutex> lk(stateMu_);
        active = disk_active_;
    }
    std::vector<uint8_t> result(length);
    size_t res_idx = 0;
    while (res_idx < length) {
        size_t block_index = offset / block_size_;
        size_t offset_in_block = offset % block_size_;
        size_t num_pairs = num_disks_ / 2;
        size_t block_on_pair = block_index / num_pairs;
        uint64_t disk_offset = static_cast<uint64_t>(block_on_pair) * block_size_ + offset_in_block;

        size_t read_len = std::min<size_t>(length - res_idx, block_size_ - offset_in_block);
        size_t memberA = raid_layout::raid10MemberA(block_index, static_cast<uint32_t>(num_disks_));
        size_t memberB = raid_layout::raid10MemberB(block_index, static_cast<uint32_t>(num_disks_));

        bool ok = false;
        if (active[memberA]) {
            ok = readMemberAligned(memberA, disk_offset, read_len, &result[res_idx]);
        }
        if (!ok && active[memberB]) {
            ok = readMemberAligned(memberB, disk_offset, read_len, &result[res_idx]);
        }
        if (!ok) {
            throw std::runtime_error("RAID 10 read failed: both members of a mirror pair failed");
        }

        res_idx += read_len;
        offset += read_len;
    }
    return result;
}

std::vector<uint8_t> VirtualRaid::read_raid1e(size_t offset, size_t length) const {
    std::vector<bool> active;
    {
        std::lock_guard<std::mutex> lk(stateMu_);
        active = disk_active_;
    }
    std::vector<uint8_t> result(length);
    size_t res_idx = 0;
    const uint32_t n = static_cast<uint32_t>(num_disks_);
    while (res_idx < length) {
        const uint64_t dataIndex = offset / block_size_;
        const size_t offset_in_block = offset % block_size_;
        const size_t read_len = std::min<size_t>(length - res_idx, block_size_ - offset_in_block);
        bool ok = false;
        for (uint32_t c = 0; c < 2 && !ok; ++c) {
            const auto loc = raid_layout::raid1eCopy(dataIndex, c, n);
            if (loc.disk >= num_disks_ || !active[loc.disk]) continue;
            const uint64_t disk_offset = loc.row * block_size_ + offset_in_block;
            ok = readMemberAligned(loc.disk, disk_offset, read_len, &result[res_idx]);
        }
        if (!ok) {
            throw std::runtime_error("RAID 1E read failed: both copies unreadable");
        }
        res_idx += read_len;
        offset += read_len;
    }
    return result;
}

std::vector<uint8_t> VirtualRaid::read_jbod(size_t offset, size_t length) const {
    std::vector<bool> active;
    {
        std::lock_guard<std::mutex> lk(stateMu_);
        active = disk_active_;
    }
    std::vector<uint8_t> result(length);
    size_t done = 0;
    uint64_t pos = offset;
    for (size_t i = 0; i < num_disks_ && done < length; ++i) {
        const uint64_t plen = memberExtentBytes(i);
        if (pos >= plen) {
            pos -= plen;
            continue;
        }
        const size_t n = static_cast<size_t>(std::min<uint64_t>(length - done, plen - pos));
        if (!active[i] || !readMemberAligned(i, pos, n, &result[done])) {
            throw std::runtime_error("JBOD read failed: member unreadable");
        }
        done += n;
        pos = 0;
    }
    if (done < length) throw std::out_of_range("Read exceeds RAID capacity");
    return result;
}

std::vector<uint8_t> VirtualRaid::read_raid50_or_60(size_t offset, size_t length, bool isRaid60) const {
    const size_t w = resolvedSpanWidth(isRaid60);
    const size_t parityPerSpan = isRaid60 ? 2u : 1u;
    if (w <= parityPerSpan || (num_disks_ % w) != 0) {
        throw std::runtime_error("Invalid RAID 50/60 span geometry");
    }
    const size_t numSpans = num_disks_ / w;
    std::vector<std::shared_ptr<VirtualRaid>> spans;
    {
        std::lock_guard<std::mutex> lk(stateMu_);
        if (cached_spans_.size() != numSpans) rebuildSpansUnlocked();
        spans = cached_spans_;
    }
    if (spans.size() != numSpans) {
        throw std::runtime_error("RAID 50/60 spans not initialized");
    }
    const size_t dataBlocksPerSpanRow = w - parityPerSpan;
    const uint64_t spanRowBytes = static_cast<uint64_t>(dataBlocksPerSpanRow) * block_size_;

    // RAID-0 stripe across the pre-built RAID-5 / RAID-6 sub-arrays in spanRowBytes quanta.
    std::vector<uint8_t> result(length);
    size_t done = 0;
    while (done < length) {
        const uint64_t cur = static_cast<uint64_t>(offset) + done;
        const uint64_t metaStripe = cur / spanRowBytes;
        const size_t spanIdx = static_cast<size_t>(metaStripe % numSpans);
        const uint64_t rowInSpan = metaStripe / numSpans;
        const uint64_t inRow = cur % spanRowBytes;
        const size_t take = static_cast<size_t>(std::min<uint64_t>(length - done, spanRowBytes - inRow));
        const uint64_t subOff = rowInSpan * spanRowBytes + inRow;
        auto chunk = spans[spanIdx]->read(static_cast<size_t>(subOff), take);
        if (chunk.size() < take) throw std::runtime_error("RAID 50/60 sub-span read short");
        std::memcpy(result.data() + done, chunk.data(), take);
        done += take;
    }
    return result;
}

std::vector<uint8_t> VirtualRaid::read_raid5e(size_t offset, size_t length) const {
    // RAID 5E (IBM/Adaptec): N disks with (N-2) data + 1 parity + 1 distributed
    // hot-spare slot per stripe row; spare rotates right-to-left while the
    // remaining (N-1) slots form a RAID-5 stripe honoring raid5_algorithm_.
    if (num_disks_ < 4) throw std::runtime_error("RAID 5E requires at least 4 disks");
    std::vector<bool> active;
    {
        std::lock_guard<std::mutex> lk(stateMu_);
        active = disk_active_;
    }
    const size_t dataSlots = num_disks_ - 2;
    const uint64_t rowBytes = static_cast<uint64_t>(dataSlots) * block_size_;
    std::vector<uint8_t> result(length);
    std::vector<size_t> activeRing;
    activeRing.reserve(num_disks_ - 1);
    size_t done = 0;
    while (done < length) {
        const uint64_t cur = static_cast<uint64_t>(offset) + done;
        const uint64_t stripe = cur / rowBytes;
        const uint64_t inRow = cur % rowBytes;
        const size_t blockInRow = static_cast<size_t>(inRow / block_size_);
        const size_t inBlock = static_cast<size_t>(inRow % block_size_);
        const size_t take = static_cast<size_t>(std::min<uint64_t>(length - done, block_size_ - inBlock));

        const size_t spareDisk = num_disks_ - 1 - static_cast<size_t>(stripe % num_disks_);
        // Active (N-1) disks in this stripe exclude spareDisk.
        activeRing.clear();
        for (size_t d = 0; d < num_disks_; ++d) {
            if (d != spareDisk) activeRing.push_back(d);
        }
        const uint32_t m = static_cast<uint32_t>(activeRing.size()); // num_disks_ - 1
        const size_t dataPos = raid_layout::raid5DataDisk(
            stripe, static_cast<uint32_t>(blockInRow), m, raid5_algorithm_);
        const size_t targetDisk = activeRing[dataPos];
        const uint64_t diskOff = stripe * block_size_ + inBlock;

        ScratchBuf buf(take);
        buf.zero();
        if (active[targetDisk] && readMemberAligned(targetDisk, diskOff, take, buf.data())) {
            std::memcpy(result.data() + done, buf.data(), take);
        } else {
            // Reconstruct via XOR of all other (m - 1) non-spare disks in this stripe.
            ScratchBuf acc(take);
            ScratchBuf tmp(take);
            acc.zero();
            tmp.zero();
            for (size_t j = 0; j < m; ++j) {
                const size_t d = activeRing[j];
                if (d == targetDisk) continue;
                if (!active[d] || !readMemberAligned(d, diskOff, take, tmp.data())) {
                    throw std::runtime_error("RAID 5E unrecoverable double failure in stripe");
                }
                raid6_math::xorRegion(acc.data(), tmp.data(), take);
            }
            std::memcpy(result.data() + done, acc.data(), take);
        }
        done += take;
    }
    return result;
}

} // namespace byteback
