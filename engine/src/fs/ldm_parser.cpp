#include "fs/ldm_parser.h"
#include "byteback_io.h"
#include "fs/virtual_raid.h"
#include "io/volume_mapper_win.h"

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <map>
#include <vector>

namespace byteback {
namespace {

uint16_t rdBe16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}
uint32_t rdBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) | p[3];
}
uint64_t rdBe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

int ldmRel(const uint8_t* buf, int n, int base, int offset) {
    const int b = base + offset;
    if (offset < 0 || b >= n) return -1;
    if (b + static_cast<int>(buf[b]) >= n) return -1;
    return static_cast<int>(buf[b]) + offset + 1;
}

uint64_t ldmVnum(const uint8_t* p, const uint8_t* end) {
    if (!p || p >= end) return 0;
    const unsigned len = *p++;
    if (len == 0 || len > 8 || p + len > end) return 0;
    uint64_t v = 0;
    for (unsigned i = 0; i < len; ++i) v = (v << 8) | p[i];
    return v;
}

bool ldmVstr(const uint8_t* p, const uint8_t* end, std::string& out) {
    out.clear();
    if (!p || p >= end) return false;
    const unsigned len = *p++;
    if (len == 0 || p + len > end) return false;
    out.assign(reinterpret_cast<const char*>(p), len);
    return true;
}

bool openVmdb(DiskReader& reader, const LdmPrivhead& ph, uint32_t& vblkSize, uint32_t& skip,
              uint32_t& finish) {
    if (ph.configSize < 19 || ph.configSize > 65536 || ph.configStart == 0) return false;
    const uint64_t disk = reader.getDiskSize();
    if (ph.configStart > (UINT64_MAX / 512) - 18) return false;
    const uint64_t vmdbOff = (ph.configStart + 17) * 512ull;
    if (vmdbOff + 512 > disk) return false;
    uint8_t sec[512] = {};
    if (!readComplete(reader.readBytes(vmdbOff, 512, sec), 512)) return false;
    if (std::memcmp(sec, "VMDB", 4) != 0) return false;
    if (rdBe16(sec + 0x12) != 4 || rdBe16(sec + 0x14) != 10) return false;
    vblkSize = rdBe32(sec + 8);
    const uint32_t vblkOff = rdBe32(sec + 0x0C);
    const uint32_t lastSeq = rdBe32(sec + 4);
    if (vblkSize < 64 || vblkSize > 512 || (512 % vblkSize) != 0 || lastSeq == 0) return false;
    skip = vblkOff >> 9;
    const uint64_t fin64 = (static_cast<uint64_t>(vblkSize) * lastSeq) >> 9;
    finish = static_cast<uint32_t>(std::min<uint64_t>(fin64, ph.configSize));
    return finish > skip;
}

} // namespace

bool parseLdmPrivhead(const uint8_t* buf, size_t n, LdmPrivhead& out) {
    out = LdmPrivhead{};
    if (!buf || n < 0x13B) return false;
    if (std::memcmp(buf, "PRIVHEAD", 8) != 0) return false;
    out.verMajor = rdBe16(buf + 0x0C);
    out.verMinor = rdBe16(buf + 0x0E);
    if (out.verMajor != 2 || (out.verMinor != 11 && out.verMinor != 12)) return false;
    out.logicalDiskStart = rdBe64(buf + 0x11B);
    out.logicalDiskSize = rdBe64(buf + 0x123);
    out.configStart = rdBe64(buf + 0x12B);
    out.configSize = rdBe64(buf + 0x133);
    if (out.logicalDiskSize == 0) return false;
    if (out.logicalDiskStart > UINT64_MAX - out.logicalDiskSize) return false;
    if (out.logicalDiskStart + out.logicalDiskSize > out.configStart) return false;
    out.diskGuid.assign(reinterpret_cast<const char*>(buf + 0x30), 64);
    const auto z = out.diskGuid.find('\0');
    if (z != std::string::npos) out.diskGuid.resize(z);
    return true;
}

bool readLdmPrivhead(DiskReader& reader, LdmPrivhead& out) {
    out = LdmPrivhead{};
    const uint32_t ss = reader.getSectorSize() ? reader.getSectorSize() : 512;
    const uint64_t disk = reader.getDiskSize();
    auto tryAt = [&](uint64_t lba) -> bool {
        const uint64_t off = lba * ss;
        if (off + ss > disk) return false;
        std::vector<uint8_t> sec(ss, 0);
        if (!readComplete(reader.readSectors(off, ss, sec.data()), ss)) return false;
        return parseLdmPrivhead(sec.data(), sec.size(), out);
    };
    if (tryAt(6)) return true;
    if (disk >= ss && tryAt((disk / ss) - 1)) return true;
    return false;
}

bool looksLikeSpacedb(const uint8_t* buf, size_t n) {
    return buf && n >= 8 && std::memcmp(buf, "SPACEDB ", 8) == 0;
}

bool parseLdmPrt3(const uint8_t* buf, size_t n, LdmPrt3& out) {
    out = LdmPrt3{};
    if (!buf || n < 0x3C) return false;
    if (std::memcmp(buf, "VBLK", 4) != 0) return false;
    if (buf[0x13] != 0x33) return false;
    const int nn = static_cast<int>(n);
    const int rObj = ldmRel(buf, nn, 0x18, 0);
    if (rObj < 0) return false;
    const int rName = ldmRel(buf, nn, 0x18, rObj);
    if (rName < 0) return false;
    const int rSize = ldmRel(buf, nn, 0x34, rName);
    if (rSize < 0) return false;
    const int rParent = ldmRel(buf, nn, 0x34, rSize);
    if (rParent < 0) return false;
    int rDisk = ldmRel(buf, nn, 0x34, rParent);
    if (rDisk < 0) return false;
    int len = rDisk;
    if (buf[0x12] & 0x08) {
        const int rIndex = ldmRel(buf, nn, 0x34, rDisk);
        if (rIndex < 0) return false;
        out.index = ldmVnum(buf + 0x34 + rDisk, buf + n);
        out.hasIndex = true;
        len = rIndex;
    }
    len += 28;
    if (len > static_cast<int>(rdBe32(buf + 0x14))) return false;
    const int startOff = 0x24 + rName;
    const int volOff = 0x2C + rName;
    if (startOff + 8 > nn || volOff + 8 > nn) return false;
    out.start = rdBe64(buf + startOff);
    out.volumeOffset = rdBe64(buf + volOff);
    out.size = ldmVnum(buf + 0x34 + rName, buf + n);
    out.parentId = ldmVnum(buf + 0x34 + rSize, buf + n);
    out.diskId = ldmVnum(buf + 0x34 + rParent, buf + n);
    return out.size > 0;
}

bool parseLdmDsk3(const uint8_t* buf, size_t n, LdmDsk3& out) {
    out = LdmDsk3{};
    if (!buf || n < 0x1C) return false;
    if (std::memcmp(buf, "VBLK", 4) != 0) return false;
    if (buf[0x13] != 0x34 && buf[0x13] != 0x44) return false;
    const int nn = static_cast<int>(n);
    const int rObj = ldmRel(buf, nn, 0x18, 0);
    if (rObj < 0) return false;
    const int rName = ldmRel(buf, nn, 0x18, rObj);
    if (rName < 0) return false;
    out.objId = ldmVnum(buf + 0x18, buf + n);
    if (out.objId == 0) return false;
    if (buf[0x13] == 0x34) return ldmVstr(buf + 0x18 + rName, buf + n, out.guid);
    const uint8_t* g = buf + 0x18 + rName;
    if (g + 16 > buf + n) return false;
    const uint32_t d1 = static_cast<uint32_t>(g[0]) | (static_cast<uint32_t>(g[1]) << 8) |
                        (static_cast<uint32_t>(g[2]) << 16) | (static_cast<uint32_t>(g[3]) << 24);
    const uint16_t d2 = static_cast<uint16_t>(g[4] | (static_cast<uint16_t>(g[5]) << 8));
    const uint16_t d3 = static_cast<uint16_t>(g[6] | (static_cast<uint16_t>(g[7]) << 8));
    char s[37];
    std::snprintf(s, sizeof(s), "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x", d1, d2, d3,
                  g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
    out.guid.assign(s);
    return true;
}

bool readLdmPrt3(DiskReader& reader, const LdmPrivhead& ph, std::vector<LdmPrt3>& out) {
    out.clear();
    uint32_t vblkSize = 0, skip = 0, finish = 0;
    if (!openVmdb(reader, ph, vblkSize, skip, finish)) return false;
    const uint64_t disk = reader.getDiskSize();
    uint8_t sec[512] = {};
    const uint32_t per = 512 / vblkSize;
    const uint32_t maxSec = std::min<uint32_t>(finish, static_cast<uint32_t>(ph.configSize));
    for (uint32_t s = skip; s < maxSec; ++s) {
        const uint64_t off = (ph.configStart + 17 + s) * 512ull;
        if (off + 512 > disk) break;
        if (!readComplete(reader.readBytes(off, 512, sec), 512)) break;
        for (uint32_t v = 0; v < per; ++v) {
            LdmPrt3 p;
            if (parseLdmPrt3(sec + v * vblkSize, vblkSize, p)) out.push_back(p);
        }
    }
    return !out.empty();
}

bool readLdmDsk3(DiskReader& reader, const LdmPrivhead& ph, std::vector<LdmDsk3>& out) {
    out.clear();
    uint32_t vblkSize = 0, skip = 0, finish = 0;
    if (!openVmdb(reader, ph, vblkSize, skip, finish)) return false;
    const uint64_t disk = reader.getDiskSize();
    uint8_t sec[512] = {};
    const uint32_t per = 512 / vblkSize;
    const uint32_t maxSec = std::min<uint32_t>(finish, static_cast<uint32_t>(ph.configSize));
    for (uint32_t s = skip; s < maxSec; ++s) {
        const uint64_t off = (ph.configStart + 17 + s) * 512ull;
        if (off + 512 > disk) break;
        if (!readComplete(reader.readBytes(off, 512, sec), 512)) break;
        for (uint32_t v = 0; v < per; ++v) {
            LdmDsk3 d;
            if (parseLdmDsk3(sec + v * vblkSize, vblkSize, d)) out.push_back(d);
        }
    }
    return !out.empty();
}

bool parseLdmCmp3(const uint8_t* buf, size_t n, LdmCmp3& out) {
    out = LdmCmp3{};
    if (!buf || n < 0x3C) return false;
    if (std::memcmp(buf, "VBLK", 4) != 0) return false;
    if (buf[0x13] != 0x32) return false;
    const int nn = static_cast<int>(n);
    const int rObj = ldmRel(buf, nn, 0x18, 0);
    if (rObj < 0) return false;
    const int rName = ldmRel(buf, nn, 0x18, rObj);
    if (rName < 0) return false;
    const int rState = ldmRel(buf, nn, 0x18, rName);
    if (rState < 0) return false;
    const int rChild = ldmRel(buf, nn, 0x1D, rState);
    if (rChild < 0) return false;
    const int rParent = ldmRel(buf, nn, 0x2D, rChild);
    if (rParent < 0) return false;
    int rStripe = 0;
    int len = rParent;
    if (buf[0x12] & 0x10) {
        rStripe = ldmRel(buf, nn, 0x2E, rParent);
        if (rStripe < 0) return false;
        const int rCols = ldmRel(buf, nn, 0x2E, rStripe);
        if (rCols < 0) return false;
        len = rCols;
    }
    len += 22;
    if (len != static_cast<int>(rdBe32(buf + 0x14))) return false;
    const int typeOff = 0x18 + rState;
    if (typeOff < 0 || typeOff >= nn) return false;
    out.objId = ldmVnum(buf + 0x18, buf + n);
    out.type = buf[typeOff];
    out.children = ldmVnum(buf + 0x1D + rState, buf + n);
    out.parentId = ldmVnum(buf + 0x2D + rChild, buf + n);
    if (rStripe > 0) out.chunkSectors = ldmVnum(buf + 0x2E + rParent, buf + n);
    return out.objId != 0;
}

bool readLdmCmp3(DiskReader& reader, const LdmPrivhead& ph, std::vector<LdmCmp3>& out) {
    out.clear();
    uint32_t vblkSize = 0, skip = 0, finish = 0;
    if (!openVmdb(reader, ph, vblkSize, skip, finish)) return false;
    const uint64_t disk = reader.getDiskSize();
    uint8_t sec[512] = {};
    const uint32_t per = 512 / vblkSize;
    const uint32_t maxSec = std::min<uint32_t>(finish, static_cast<uint32_t>(ph.configSize));
    for (uint32_t s = skip; s < maxSec; ++s) {
        const uint64_t off = (ph.configStart + 17 + s) * 512ull;
        if (off + 512 > disk) break;
        if (!readComplete(reader.readBytes(off, 512, sec), 512)) break;
        for (uint32_t v = 0; v < per; ++v) {
            LdmCmp3 c;
            if (parseLdmCmp3(sec + v * vblkSize, vblkSize, c)) out.push_back(c);
        }
    }
    return !out.empty();
}

std::shared_ptr<VirtualRaid> assembleLdmFromOpenDisks(const std::vector<DiskReader*>& disks) {
    if (disks.empty() || disks.size() > 16) return nullptr;
    struct Member {
        DiskReader* d = nullptr;
        LdmPrivhead ph;
        std::map<uint64_t, std::string> idToGuid;
    };
    std::vector<Member> members;
    members.reserve(disks.size());
    for (DiskReader* d : disks) {
        if (!d || !d->isOpen()) return nullptr;
        LdmPrivhead ph;
        if (!readLdmPrivhead(*d, ph)) continue;
        Member m;
        m.d = d;
        m.ph = std::move(ph);
        std::vector<LdmDsk3> dsks;
        if (readLdmDsk3(*d, m.ph, dsks)) {
            for (const auto& x : dsks) {
                if (x.objId != 0 && !x.guid.empty()) m.idToGuid[x.objId] = x.guid;
            }
        }
        members.push_back(std::move(m));
    }
    auto guidForDiskId = [&](uint64_t diskId) -> std::string {
        if (diskId == 0) return {};
        for (const auto& m : members) {
            const auto it = m.idToGuid.find(diskId);
            if (it != m.idToGuid.end()) return it->second;
        }
        return {};
    };
    auto memberForGuid = [&](const std::string& guid) -> const Member* {
        if (guid.empty()) return nullptr;
        for (const auto& m : members) {
            if (m.ph.diskGuid.size() == guid.size() &&
                std::equal(m.ph.diskGuid.begin(), m.ph.diskGuid.end(), guid.begin(),
                           [](unsigned char a, unsigned char b) {
                               return std::tolower(a) == std::tolower(b);
                           }))
                return &m;
        }
        return nullptr;
    };
    auto ldmExtentByteRange = [](const LdmPrivhead& ph, const LdmPrt3& prt, uint32_t ss,
                                 uint64_t& offOut, uint64_t& lenOut) -> bool {
        if (ss == 0) ss = 512;
        if (prt.size == 0) return false;
        if (ph.logicalDiskStart > UINT64_MAX - prt.start) return false;
        const uint64_t startSec = ph.logicalDiskStart + prt.start;
        if (startSec > UINT64_MAX / ss) return false;
        if (prt.size > UINT64_MAX / ss) return false;
        const uint64_t off = startSec * ss;
        const uint64_t len = prt.size * ss;
        if (off > UINT64_MAX - len) return false;
        offOut = off;
        lenOut = len;
        return true;
    };

    struct Ext {
        DiskReader* disk = nullptr; // nullptr = known disk from VMDB currently missing/offline
        LdmPrivhead ph;
        LdmPrt3 prt;
    };
    std::vector<Ext> all;
    for (const auto& m : members) {
        std::vector<LdmPrt3> prts;
        if (!readLdmPrt3(*m.d, m.ph, prts)) continue;
        for (const auto& p : prts) {
            const std::string targetGuid = guidForDiskId(p.diskId);
            if (!targetGuid.empty()) {
                if (const auto* hit = memberForGuid(targetGuid)) {
                    all.push_back({hit->d, hit->ph, p});
                } else {
                    // VMDB maps p.diskId to a GUID that is not present among open disks:
                    // keep slot as missing (nullptr) rather than aliasing &m!
                    all.push_back({nullptr, LdmPrivhead{}, p});
                }
            } else {
                // Minimal single/multi-disk fixtures without DSK3 records bind locally.
                all.push_back({m.d, m.ph, p});
            }
        }
    }
    if (all.size() < 2) return nullptr;

    std::map<uint64_t, std::vector<Ext>> groups;
    for (const auto& e : all) {
        const uint64_t key = e.prt.parentId != 0 ? e.prt.parentId : (0x100000000ull + e.prt.start);
        auto& v = groups[key];
        bool dup = false;
        for (auto& x : v) {
            if (x.prt.diskId == e.prt.diskId && x.prt.start == e.prt.start &&
                x.prt.volumeOffset == e.prt.volumeOffset && x.prt.index == e.prt.index) {
                if (!x.disk && e.disk) x = e;
                dup = true;
                break;
            }
        }
        if (!dup) v.push_back(e);
    }

    auto contiguous = [](const std::vector<Ext>& v) {
        if (v.size() < 2) return false;
        for (size_t i = 1; i < v.size(); ++i) {
            if (v[i - 1].prt.volumeOffset > UINT64_MAX - v[i - 1].prt.size) return false;
            if (v[i].prt.volumeOffset != v[i - 1].prt.volumeOffset + v[i - 1].prt.size) return false;
        }
        return true;
    };

    auto buildJbod = [&](const std::vector<Ext>& v) -> std::shared_ptr<VirtualRaid> {
        std::vector<std::shared_ptr<DiskReader>> jMembers;
        std::vector<uint64_t> offs, lens;
        jMembers.reserve(v.size());
        for (const auto& e : v) {
            if (!e.disk) return nullptr;
            auto c = e.disk->clone();
            if (!c) return nullptr;
            uint32_t ss = e.disk->getSectorSize();
            if (ss == 0) ss = 512;
            uint64_t off = 0, len = 0;
            if (!ldmExtentByteRange(e.ph, e.prt, ss, off, len)) return nullptr;
            if (off + len > e.disk->getDiskSize()) return nullptr;
            jMembers.push_back(std::shared_ptr<DiskReader>(std::move(c)));
            offs.push_back(off);
            lens.push_back(len);
        }
        try {
            return std::make_shared<VirtualRaid>(RaidLevel::JBOD, std::move(jMembers), 0, 0,
                                                 raid_layout::Raid5Algorithm::LeftAsymmetric,
                                                 std::move(offs), std::move(lens));
        } catch (...) {
            return nullptr;
        }
    };

    auto buildStriped = [&](RaidLevel level, const std::vector<Ext>& v,
                            uint64_t stripeBytes) -> std::shared_ptr<VirtualRaid> {
        if (stripeBytes == 0) return nullptr;
        uint32_t defaultSs = 0;
        size_t missingCount = 0;
        for (const auto& e : v) {
            if (e.disk) {
                if (defaultSs == 0) {
                    defaultSs = e.disk->getSectorSize();
                    if (defaultSs == 0) defaultSs = 512;
                }
            } else {
                ++missingCount;
            }
        }
        if (defaultSs == 0) return nullptr;
        if (level == RaidLevel::RAID0 && missingCount > 0) return nullptr;
        if (level == RaidLevel::RAID5 && missingCount > 1) return nullptr;

        std::vector<std::shared_ptr<DiskReader>> sMembers;
        std::vector<uint64_t> offs, lens;
        std::vector<size_t> failedSlots;
        sMembers.reserve(v.size());
        offs.reserve(v.size());
        lens.reserve(v.size());
        for (size_t idx = 0; idx < v.size(); ++idx) {
            const auto& e = v[idx];
            if (!e.disk) {
                if (e.prt.size == 0 || e.prt.size > UINT64_MAX / defaultSs) return nullptr;
                const uint64_t len = e.prt.size * defaultSs;
                auto dummy = std::make_shared<DiskReader>();
                dummy->attachZeroVolume(len, defaultSs);
                sMembers.push_back(std::move(dummy));
                offs.push_back(0);
                lens.push_back(len);
                failedSlots.push_back(idx);
                continue;
            }
            auto c = e.disk->clone();
            if (!c) return nullptr;
            uint32_t ss = e.disk->getSectorSize();
            if (ss == 0) ss = 512;
            uint64_t off = 0, len = 0;
            if (!ldmExtentByteRange(e.ph, e.prt, ss, off, len)) return nullptr;
            if (off + len > e.disk->getDiskSize()) return nullptr;
            sMembers.push_back(std::shared_ptr<DiskReader>(std::move(c)));
            offs.push_back(off);
            lens.push_back(len);
        }
        try {
            auto raid = std::make_shared<VirtualRaid>(level, std::move(sMembers),
                                                      static_cast<size_t>(stripeBytes), 0,
                                                      raid_layout::Raid5Algorithm::LeftAsymmetric,
                                                      std::move(offs), std::move(lens));
            for (size_t slot : failedSlots) raid->fail_disk(slot);
            return raid;
        } catch (...) {
            return nullptr;
        }
    };

    std::map<uint64_t, LdmCmp3> cmps;
    for (const auto& m : members) {
        std::vector<LdmCmp3> raw;
        if (!readLdmCmp3(*m.d, m.ph, raw)) continue;
        for (const auto& c : raw) {
            if (c.objId != 0 && cmps.find(c.objId) == cmps.end()) cmps[c.objId] = c;
        }
    }

    std::shared_ptr<VirtualRaid> fallback;
    for (const auto& kv : cmps) {
        const auto& c = kv.second;
        if (c.chunkSectors == 0) continue;
        auto it = groups.find(c.objId);
        if (it == groups.end()) continue;
        auto v = it->second;
        const bool anyIndexed = std::any_of(v.begin(), v.end(), [](const Ext& e) { return e.prt.hasIndex; });
        std::sort(v.begin(), v.end(), [anyIndexed](const Ext& a, const Ext& b) {
            if (anyIndexed && a.prt.index != b.prt.index) return a.prt.index < b.prt.index;
            return a.prt.volumeOffset < b.prt.volumeOffset;
        });
        RaidLevel level = RaidLevel::RAID0;
        if (c.type == 1 && v.size() >= 2) level = RaidLevel::RAID0;
        else if (c.type == 3 && v.size() >= 3) level = RaidLevel::RAID5;
        else continue;
        uint32_t ss = 0;
        std::vector<DiskReader*> uniq;
        for (const auto& e : v) {
            if (!e.disk) continue;
            if (ss == 0) {
                ss = e.disk->getSectorSize();
                if (ss == 0) ss = 512;
            }
            if (std::find(uniq.begin(), uniq.end(), e.disk) == uniq.end()) uniq.push_back(e.disk);
        }
        if (ss == 0 || c.chunkSectors > UINT64_MAX / ss) continue;
        auto raid = buildStriped(level, v, c.chunkSectors * static_cast<uint64_t>(ss));
        if (!raid) continue;
        if (uniq.size() >= 2) return raid;
        if (!fallback) fallback = std::move(raid);
    }

    // LDM Mirrored Volume (RAID-1): a VOL5 volume owning >= 2 sibling CMP3
    // components of type COMP_BASIC (type == 2, chunkSectors == 0) sharing the
    // same parentId, where each CMP3 is one mirror plex.
    std::map<uint64_t, std::vector<LdmCmp3>> mirrorByVol;
    for (const auto& kv : cmps) {
        const auto& c = kv.second;
        if (c.type == 2 && c.chunkSectors == 0 && c.parentId != 0) {
            mirrorByVol[c.parentId].push_back(c);
        }
    }
    for (const auto& kv : mirrorByVol) {
        const auto& plexCmps = kv.second;
        if (plexCmps.size() < 2) continue;
        struct Plex {
            std::shared_ptr<DiskReader> reader;
            uint64_t off = 0;
            uint64_t len = 0;
            uint64_t expectedBytes = 0;
            bool missing = false;
        };
        std::vector<Plex> plexes;
        std::vector<DiskReader*> uniq;
        uint32_t mirrorSs = 512;
        size_t livePlexes = 0;
        uint64_t liveBytes = 0;
        for (const auto& cmp : plexCmps) {
            auto it = groups.find(cmp.objId);
            if (it == groups.end() || it->second.empty()) continue;
            auto v = it->second;
            std::sort(v.begin(), v.end(), [](const Ext& a, const Ext& b) {
                return a.prt.volumeOffset < b.prt.volumeOffset;
            });
            if (v.size() >= 2 && !contiguous(v)) continue;
            if (v[0].prt.volumeOffset != 0) continue;
            bool plexMissing = false;
            uint64_t totalSectors = 0;
            for (const auto& e : v) {
                if (!e.disk) plexMissing = true;
                else {
                    uint32_t es = e.disk->getSectorSize();
                    if (es != 0) mirrorSs = es;
                    if (std::find(uniq.begin(), uniq.end(), e.disk) == uniq.end()) uniq.push_back(e.disk);
                }
                if (totalSectors > UINT64_MAX - e.prt.size) {
                    totalSectors = 0;
                    break;
                }
                totalSectors += e.prt.size;
            }
            if (totalSectors == 0 || totalSectors > UINT64_MAX / mirrorSs) continue;
            Plex pl;
            pl.expectedBytes = totalSectors * mirrorSs;
            if (plexMissing) {
                pl.missing = true;
                plexes.push_back(std::move(pl));
                continue;
            }
            if (v.size() == 1) {
                auto cloned = v[0].disk->clone();
                if (!cloned) continue;
                uint32_t ss = v[0].disk->getSectorSize();
                if (ss == 0) ss = 512;
                uint64_t off = 0, len = 0;
                if (!ldmExtentByteRange(v[0].ph, v[0].prt, ss, off, len)) continue;
                if (off + len > v[0].disk->getDiskSize()) continue;
                pl.reader = std::shared_ptr<DiskReader>(std::move(cloned));
                pl.off = off;
                pl.len = len;
            } else {
                auto jbod = buildJbod(v);
                if (!jbod || jbod->capacity() == 0) continue;
                auto r = std::make_shared<DiskReader>();
                r->setRaidBackend(jbod);
                pl.reader = std::move(r);
                pl.off = 0;
                pl.len = jbod->capacity();
            }
            liveBytes = (liveBytes == 0) ? pl.len : std::min<uint64_t>(liveBytes, pl.len);
            ++livePlexes;
            plexes.push_back(std::move(pl));
        }
        if (plexes.size() < 2 || livePlexes == 0 || liveBytes == 0) continue;
        std::vector<std::shared_ptr<DiskReader>> mReaders;
        std::vector<uint64_t> offs, lens;
        std::vector<size_t> failedSlots;
        mReaders.reserve(plexes.size());
        offs.reserve(plexes.size());
        lens.reserve(plexes.size());
        for (size_t i = 0; i < plexes.size(); ++i) {
            if (plexes[i].missing) {
                auto dummy = std::make_shared<DiskReader>();
                dummy->attachZeroVolume(liveBytes, mirrorSs);
                mReaders.push_back(std::move(dummy));
                offs.push_back(0);
                lens.push_back(liveBytes);
                failedSlots.push_back(i);
            } else {
                mReaders.push_back(std::move(plexes[i].reader));
                offs.push_back(plexes[i].off);
                lens.push_back(plexes[i].len);
            }
        }
        try {
            auto raid = std::make_shared<VirtualRaid>(RaidLevel::RAID1, std::move(mReaders), 0, 0,
                                                      raid_layout::Raid5Algorithm::LeftAsymmetric,
                                                      std::move(offs), std::move(lens));
            for (size_t slot : failedSlots) raid->fail_disk(slot);
            if (uniq.size() >= 2 || !failedSlots.empty()) return raid;
            if (!fallback) fallback = std::move(raid);
        } catch (...) {
            continue;
        }
    }

    for (auto& g : groups) {
        if (cmps.count(g.first)) {
            const uint8_t t = cmps[g.first].type;
            if ((t == 1 || t == 3) && cmps[g.first].chunkSectors != 0) continue;
        }
        auto& v = g.second;
        std::sort(v.begin(), v.end(), [](const Ext& a, const Ext& b) {
            return a.prt.volumeOffset < b.prt.volumeOffset;
        });
        if (!contiguous(v)) continue;
        std::vector<DiskReader*> uniq;
        for (const auto& e : v) {
            if (e.disk && std::find(uniq.begin(), uniq.end(), e.disk) == uniq.end()) uniq.push_back(e.disk);
        }
        auto raid = buildJbod(v);
        if (!raid) continue;
        if (uniq.size() >= 2) return raid;
        if (!fallback) fallback = std::move(raid);
    }
    return fallback;
}

std::shared_ptr<VirtualRaid> assembleLdmFromEvidencePaths(const std::vector<std::string>& paths) {
    if (paths.empty() || paths.size() > 16) return nullptr;
    std::vector<std::shared_ptr<DiskReader>> owned;
    std::vector<DiskReader*> raw;
    owned.reserve(paths.size());
    raw.reserve(paths.size());
    for (const auto& p : paths) {
        if (p.size() > 4096 || !isEvidenceImagePath(p)) return nullptr;
        auto r = std::make_shared<DiskReader>();
        std::string err;
        if (!r->attachEvidenceImage(p, &err)) return nullptr;
        raw.push_back(r.get());
        owned.push_back(std::move(r));
    }
    return assembleLdmFromOpenDisks(raw);
}

} // namespace byteback
