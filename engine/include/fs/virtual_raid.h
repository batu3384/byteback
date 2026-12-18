#pragma once

#include <vector>
#include <cstdint>
#include <cstddef>
#include <stdexcept>
#include <memory>
#include <mutex>
#include <string>
#include "byteback_io.h"
#include "fs/raid6_math.h"
#include "fs/raid_layout.h"

namespace byteback {

enum class RaidLevel {
    RAID0,
    RAID1,
    RAID5,
    RAID6,
    RAID10,
    JBOD,   // mdadm LINEAR / concat; Disk Drill JBOD
    RAID1E, // 2-copy near; slot=D*2+copy; NAPI 6
    RAID50, // stripe of RAID-5 spans (2+ spans of >=3 disks each)
    RAID60, // stripe of RAID-6 spans (2+ spans of >=4 disks each)
    RAID5E, // RAID-5 with rotating distributed hot-spare slot
    RAID4   // dedicated parity disk (disk N-1, or disk 0 when reverseLayout=true)
};

// Reconstruct IPC trust boundary: power-of-two stripe, 512 B .. 1 MiB.
// VirtualRaid itself accepts any non-zero stripe so unit tests can use 4 KiB.
inline bool isRaidStripeSize(size_t n) {
    constexpr size_t kMin = 512;
    constexpr size_t kMax = 1024u * 1024u;
    return n >= kMin && n <= kMax && (n & (n - 1)) == 0;
}

// Software reconstruction of a degraded or broken RAID array over physical
// disks. All reads go through the member DiskReaders; nothing is written
// back to the physical media (forensic read-only by design).
//
// Layouts:
//   RAID0  — left-synchronous stripe, block i lives on disk (i % N).
//            No redundancy: an unreadable member throws (not silent zeros).
//   RAID1  — mirror; reads from the first healthy member
//   RAID5  — left-asymmetric (default) or left-symmetric (mdadm);
//            rotating parity; single-disk failure reconstructed via XOR
//   RAID6  — double parity (P = XOR, Q = GF(2^8) Reed-Solomon); tolerates
//            two simultaneous failures
//   RAID10 — stripe of mirrors (pairs: 0+1, 2+3, ...); tolerates one
//            failure per mirrored pair
//   JBOD   — concatenate member payloads in order (mdadm LINEAR). No stripe.
//   RAID1E — 2-copy near (odd N typical): copies at consecutive slots.
class VirtualRaid : public VirtualVolume {
public:
    VirtualRaid(RaidLevel level, const std::vector<int>& drive_indices, size_t block_size,
                uint64_t data_offset_bytes = 0,
                raid_layout::Raid5Algorithm raid5_algorithm = raid_layout::Raid5Algorithm::LeftAsymmetric);

    // Assembly from already-opened member readers (unit tests, pre-loaded images).
    VirtualRaid(RaidLevel level, std::vector<std::shared_ptr<DiskReader>> members, size_t block_size,
                uint64_t data_offset_bytes = 0,
                raid_layout::Raid5Algorithm raid5_algorithm = raid_layout::Raid5Algorithm::LeftAsymmetric,
                std::vector<uint64_t> member_data_offsets = {},
                std::vector<uint64_t> member_data_lengths = {});

    VirtualRaid(VirtualRaid&& other) noexcept;
    VirtualRaid& operator=(VirtualRaid&& other) noexcept;
    VirtualRaid(const VirtualRaid&) = delete;
    VirtualRaid& operator=(const VirtualRaid&) = delete;

    // Convenience: one in-memory image per member disk.
    static VirtualRaid fromImages(RaidLevel level, std::vector<std::vector<uint8_t>> images,
                                  size_t block_size, uint64_t data_offset_bytes = 0,
                                  raid_layout::Raid5Algorithm raid5_algorithm = raid_layout::Raid5Algorithm::LeftAsymmetric);

    // Local evidence files (RAW/E01/VHD family). Rejects devices, http(s), /dev/.
    static VirtualRaid fromEvidencePaths(RaidLevel level, const std::vector<std::string>& paths,
                                         size_t block_size, uint64_t data_offset_bytes = 0,
                                         raid_layout::Raid5Algorithm raid5_algorithm = raid_layout::Raid5Algorithm::LeftAsymmetric);

    // Layered / nested RAID: assemble a RAID level over already-assembled
    // VirtualVolumes (e.g. RAID-0 over RAID-5, mdadm over Storage Spaces,
    // or BitLocker over RAID-50/60).
    static std::shared_ptr<VirtualRaid> fromVirtualVolumes(
        RaidLevel level, std::vector<std::shared_ptr<VirtualVolume>> layers,
        size_t block_size, uint64_t data_offset_bytes = 0,
        raid_layout::Raid5Algorithm raid5_algorithm = raid_layout::Raid5Algorithm::LeftAsymmetric);

    // Span width (disks per parity group) for RAID50 (default 3+) / RAID60 (default 4+).
    void setSpanWidth(size_t spanWidth);
    size_t spanWidth() const { return span_width_; }

    // Custom parity delay (HP/Areca delayed parity: rotate every `delay` stripes, 1..256).
    void setParityDelay(size_t delay);
    size_t parityDelay() const { return parity_delay_; }

    // Reverse RAID: invert logical block ordering within each stripe row (and disk 0 parity on RAID-4).
    void setReverseLayout(bool reverse);
    bool reverseLayout() const { return reverse_layout_; }

    // SNIA DDF hardware RAID-6 Q-syndrome ordering: Q = XOR_{i != P,Q} 2^i * D_i.
    void setDdfLayout(bool ddf);
    bool ddfLayout() const { return ddf_layout_; }

    // Reads are read-only; write() always throws (forensic mode).
    void write(size_t offset, const std::vector<uint8_t>& data);
    std::vector<uint8_t> read(size_t offset, size_t length) const override;

    // Logical capacity of the assembled array in bytes.
    uint64_t capacity() const override;

    void fail_disk(size_t disk_index);
    void reconstruct_disk(size_t disk_index);
    bool is_disk_active(size_t disk_index) const;

    size_t num_disks() const { return num_disks_; }
    RaidLevel level() const { return level_; }
    size_t blockSize() const { return block_size_; }
    uint64_t dataOffsetBytes() const { return data_offset_bytes_; }
    // Imaging resume identity: level, stripe, offset, capacity, failed-disk
    // mask, member drive index + first 16 bytes. Same-size arrays no longer
    // collide on "raid:<capacity>" alone.
    std::string resumeKey() const override;

private:
    void initFromMembers(std::vector<std::shared_ptr<DiskReader>> members);

    RaidLevel level_;
    size_t num_disks_;
    uint64_t disk_size_;
    size_t block_size_;
    size_t span_width_ = 0; // 0 = auto (num_disks / 2 for RAID50/60)
    size_t parity_delay_ = 1; // 1 = standard per-stripe rotation; >1 = delayed parity
    bool reverse_layout_ = false; // true = reverse stripe/block slot order (Reverse RAID)
    bool ddf_layout_ = false; // true = SNIA DDF RAID-6 Q-slot ordering (2^disk)
    uint64_t data_offset_bytes_ = 0;
    std::vector<uint64_t> member_data_offsets_;
    std::vector<uint64_t> member_data_lengths_;
    raid_layout::Raid5Algorithm raid5_algorithm_ = raid_layout::Raid5Algorithm::LeftAsymmetric;
    std::vector<std::shared_ptr<byteback::DiskReader>> disk_readers_;
    mutable std::mutex stateMu_;
    mutable std::vector<bool> disk_active_;
    mutable std::vector<std::shared_ptr<VirtualRaid>> cached_spans_;
    void rebuildSpansUnlocked() const;

    // Sector-aligned read of [offset, offset+length) from one member disk.
    // DiskReader::readSectors rejects unaligned offsets/sizes, and RAID
    // arithmetic produces byte-granular block offsets — so this helper rounds
    // down/up to sector boundaries and slices the requested range out of the
    // aligned result. Zeros `out` on read failure so XOR reconstruction is
    // not poisoned by stale bytes. Callers without redundancy (RAID0) must
    // treat false as unread and throw — zeros are not file content.
    // `offset` is payload-relative; data_offset_bytes_ is added here so every
    // RAID level inherits the per-member reservation.
    bool readMemberAligned(size_t disk_idx, uint64_t offset, size_t length, uint8_t* out) const;
    uint64_t memberPayloadBytes() const;
    uint64_t memberBase(size_t disk_idx) const;

    std::vector<uint8_t> read_raid0(size_t offset, size_t length) const;
    std::vector<uint8_t> read_raid1(size_t offset, size_t length) const;
    std::vector<uint8_t> read_raid4(size_t offset, size_t length) const;
    std::vector<uint8_t> read_raid5(size_t offset, size_t length) const;
    std::vector<uint8_t> read_raid6(size_t offset, size_t length) const;
    std::vector<uint8_t> read_raid10(size_t offset, size_t length) const;
    std::vector<uint8_t> read_jbod(size_t offset, size_t length) const;
    std::vector<uint8_t> read_raid1e(size_t offset, size_t length) const;
    std::vector<uint8_t> read_raid50_or_60(size_t offset, size_t length, bool isRaid60) const;
    std::vector<uint8_t> read_raid5e(size_t offset, size_t length) const;
    size_t resolvedSpanWidth(bool isRaid60) const;
    uint64_t memberExtentBytes(size_t disk_idx) const;
};

} // namespace byteback
