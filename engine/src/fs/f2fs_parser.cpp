#include "fs/f2fs_parser.h"

#include <algorithm>
#include <cstring>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace byteback {
namespace f2fs {

namespace {

uint16_t rdLe16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}
uint32_t rdLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}
uint64_t rdLe64(const uint8_t* p) {
    return static_cast<uint64_t>(rdLe32(p)) | (static_cast<uint64_t>(rdLe32(p + 4)) << 32);
}

bool parseSuperblockBuf(const uint8_t* buf, size_t len, F2fsSuperblock& out) {
    if (!buf || len < 1024) return false;
    const uint32_t magic = rdLe32(buf + 0);
    if (magic != kF2fsSuperMagic) return false;
    const uint32_t logBlk = rdLe32(buf + 16);
    if (logBlk != 12u) return false; // F2FS fixed 4096-byte blocks
    const uint32_t segCount = rdLe32(buf + 36);
    const uint32_t natSegs = rdLe32(buf + 48);
    const uint32_t natBlk = rdLe32(buf + 80);
    const uint32_t mainBlk = rdLe32(buf + 88);
    const uint32_t rootIno = rdLe32(buf + 92);
    if (segCount == 0 || natSegs == 0 || natSegs > 4096 || natBlk == 0 || rootIno == 0) return false;

    out = F2fsSuperblock{};
    out.magic = magic;
    out.majorVer = rdLe16(buf + 4);
    out.minorVer = rdLe16(buf + 6);
    out.blockSize = 1u << logBlk;
    out.segmentCount = segCount;
    out.segmentCountNat = natSegs;
    out.cpBlkAddr = rdLe32(buf + 72);
    out.natBlkAddr = natBlk;
    out.mainBlkAddr = mainBlk;
    out.rootIno = rootIno;

    // Volume label: UTF-16LE[512] at offset 124
    for (size_t i = 0; i < 256 && 124 + i * 2 + 1 < len; ++i) {
        const uint16_t ch = rdLe16(buf + 124 + i * 2);
        if (ch == 0) break;
        if (ch < 0x80) out.volumeName.push_back(static_cast<char>(ch));
    }
    return true;
}

struct NatEntry {
    uint32_t ino = 0;
    uint32_t blkAddr = 0;
};

struct F2fsDentry {
    uint32_t ino = 0;
    uint8_t fileType = 0; // 1=REG, 2=DIR
    std::string name;
};

bool isSafeName(const std::string& s) {
    if (s.empty() || s == "." || s == "..") return false;
    for (unsigned char c : s) {
        if (c < 0x20 || c == '/' || c == '\\') return false;
    }
    return true;
}

void parseDentrySlots(const uint8_t* bitmap, size_t bitmapBytes,
                      const uint8_t* entries, const uint8_t* names,
                      size_t maxSlots, std::vector<F2fsDentry>& out) {
    size_t slot = 0;
    while (slot < maxSlots) {
        const size_t bIdx = slot / 8;
        if (bIdx >= bitmapBytes) break;
        if ((bitmap[bIdx] & (1u << (slot % 8))) == 0) {
            ++slot;
            continue;
        }
        const uint8_t* ent = entries + slot * 11;
        const uint32_t ino = rdLe32(ent + 4);
        const uint16_t nameLen = rdLe16(ent + 8);
        const uint8_t ftype = ent[10];
        const size_t slotsUsed = std::max<size_t>(1, (nameLen + 7u) / 8u);
        if (ino != 0 && nameLen > 0 && nameLen <= 255 && slot + slotsUsed <= maxSlots) {
            std::string nm(reinterpret_cast<const char*>(names + slot * 8), nameLen);
            if (isSafeName(nm)) {
                out.push_back({ino, ftype, std::move(nm)});
            }
        }
        slot += slotsUsed;
    }
}

void extractInodeRuns(DiskReader& reader, uint64_t partOff, uint64_t partSize, uint32_t sectorSize,
                      const std::unordered_map<uint32_t, NatEntry>& nat,
                      const uint8_t inodeBlk[kF2fsBlockSize], uint64_t fileSize,
                      std::vector<FileRecord::DataRun>& runsOut,
                      std::vector<uint8_t>& residentOut) {
    const uint8_t inlineFlags = inodeBlk[2];
    const size_t extraBytes = ((inlineFlags & kExtraAttr) != 0) ? rdLe16(inodeBlk + 360) : 0u;
    const size_t addrBase = 360u + std::min<size_t>(extraBytes, 256u);

    if ((inlineFlags & kInlineData) != 0 && fileSize > 0 && addrBase + 4 < 4052) {
        const size_t avail = 4052u - (addrBase + 4);
        const size_t take = static_cast<size_t>(std::min<uint64_t>(fileSize, avail));
        residentOut.assign(inodeBlk + addrBase + 4, inodeBlk + addrBase + 4 + take);
        return;
    }

    const uint64_t maxBlocks = (fileSize + kF2fsBlockSize - 1) / kF2fsBlockSize;
    const uint64_t maxPartBlocks = partSize / kF2fsBlockSize;
    const uint32_t secsPerBlk = kF2fsBlockSize / sectorSize;
    uint64_t collected = 0;

    auto pushBlock = [&](uint32_t blkAddr) {
        if (blkAddr == 0 || blkAddr == 0xFFFFFFFFu || blkAddr >= maxPartBlocks) return;
        const uint64_t physOff = partOff + static_cast<uint64_t>(blkAddr) * kF2fsBlockSize;
        const uint64_t startSec = physOff / sectorSize;
        if (!runsOut.empty() && runsOut.back().startSector + runsOut.back().sectorCount == startSec) {
            runsOut.back().sectorCount += secsPerBlk;
        } else {
            FileRecord::DataRun r;
            r.startSector = startSec;
            r.sectorCount = secsPerBlk;
            runsOut.push_back(r);
        }
    };

    const size_t directCount = (addrBase < 4052u) ? (4052u - addrBase) / 4u : 0u;
    for (size_t i = 0; i < directCount && collected < maxBlocks; ++i) {
        const uint32_t ba = rdLe32(inodeBlk + addrBase + i * 4);
        pushBlock(ba);
        ++collected;
    }

    // Direct node blocks i_nid[0..1] (at offset 4052; each direct node holds 1018 block addrs @0)
    for (int d = 0; d < 2 && collected < maxBlocks; ++d) {
        const uint32_t nid = rdLe32(inodeBlk + 4052 + d * 4);
        if (nid == 0) continue;
        auto it = nat.find(nid);
        if (it == nat.end() || it->second.blkAddr == 0 || it->second.blkAddr >= maxPartBlocks) continue;
        uint8_t dnode[kF2fsBlockSize]{};
        if (!reader.readBytes(partOff + static_cast<uint64_t>(it->second.blkAddr) * kF2fsBlockSize,
                              kF2fsBlockSize, dnode).success) {
            continue;
        }
        for (size_t j = 0; j < 1018 && collected < maxBlocks; ++j) {
            pushBlock(rdLe32(dnode + j * 4));
            ++collected;
        }
    }
}

} // namespace

bool probeF2fsSuperblock(DiskReader& reader, uint64_t partitionOffsetBytes, F2fsSuperblock& out) {
    uint8_t buf[1024]{};
    if (reader.readBytes(partitionOffsetBytes + 1024, sizeof(buf), buf).success &&
        parseSuperblockBuf(buf, sizeof(buf), out)) {
        return true;
    }
    if (reader.readBytes(partitionOffsetBytes + 5120, sizeof(buf), buf).success &&
        parseSuperblockBuf(buf, sizeof(buf), out)) {
        return true;
    }
    return false;
}

bool scanF2fsAt(DiskReader& reader,
                std::function<void(const FileRecord&)> callback,
                std::atomic<bool>* isRunning,
                uint64_t partitionOffsetBytes,
                uint64_t partitionSizeBytes) {
    if (!callback) return false;
    F2fsSuperblock sb;
    if (!probeF2fsSuperblock(reader, partitionOffsetBytes, sb)) return false;
    if (partitionSizeBytes == 0) {
        partitionSizeBytes = reader.getDiskSize() > partitionOffsetBytes
                                 ? reader.getDiskSize() - partitionOffsetBytes
                                 : 0;
    }
    const uint32_t sectorSize = reader.getSectorSize() ? reader.getSectorSize() : 512u;
    const uint64_t maxPartBlocks = partitionSizeBytes / kF2fsBlockSize;

    // Emit volume sentinel
    {
        FileRecord vol;
        vol.id = -1;
        vol.name = sb.volumeName.empty() ? "F2FS_Volume" : sb.volumeName;
        vol.path = "/";
        vol.sizeBytes = partitionSizeBytes;
        vol.startSector = partitionOffsetBytes / sectorSize;
        vol.endSector = (partitionOffsetBytes + partitionSizeBytes + sectorSize - 1) / sectorSize;
        vol.status = 1;
        vol.confidence = 90;
        vol.category = "System";
        vol.source = "f2fs_volume";
        callback(vol);
    }

    // Load NAT (cap at 512 NAT blocks = ~232K nodes to stay bounded on huge images).
    const uint32_t natBlocksToRead = std::min<uint32_t>(sb.segmentCountNat * 512u, 512u);
    std::unordered_map<uint32_t, NatEntry> nat;
    uint8_t natBlk[kF2fsBlockSize]{};
    for (uint32_t nb = 0; nb < natBlocksToRead; ++nb) {
        if (isRunning && !isRunning->load()) break;
        const uint64_t blkOff = partitionOffsetBytes + static_cast<uint64_t>(sb.natBlkAddr + nb) * kF2fsBlockSize;
        if (blkOff + kF2fsBlockSize > partitionOffsetBytes + partitionSizeBytes) break;
        if (!reader.readBytes(blkOff, kF2fsBlockSize, natBlk).success) continue;
        for (uint32_t e = 0; e < 455; ++e) {
            const uint8_t* p = natBlk + e * 9;
            const uint32_t ino = rdLe32(p + 1);
            const uint32_t ba = rdLe32(p + 5);
            if (ino == 0 || ba == 0 || ba >= maxPartBlocks) continue;
            const uint32_t nid = nb * 455u + e;
            nat[nid] = {ino, ba};
        }
    }

    std::unordered_set<uint32_t> visitedInos;
    int64_t fileIdx = 0;

    auto readInodeBlock = [&](uint32_t ino, uint8_t outBlk[kF2fsBlockSize]) -> bool {
        auto it = nat.find(ino);
        if (it == nat.end() || it->second.blkAddr == 0 || it->second.blkAddr >= maxPartBlocks) return false;
        const uint64_t off = partitionOffsetBytes + static_cast<uint64_t>(it->second.blkAddr) * kF2fsBlockSize;
        return reader.readBytes(off, kF2fsBlockSize, outBlk).success;
    };

    // Walk live directory tree starting at sb.rootIno
    struct DirFrame {
        uint32_t ino;
        std::string path;
    };
    std::vector<DirFrame> stack;
    stack.push_back({sb.rootIno, "/"});
    visitedInos.insert(sb.rootIno);

    while (!stack.empty()) {
        if (isRunning && !isRunning->load()) break;
        const DirFrame cur = std::move(stack.back());
        stack.pop_back();

        uint8_t dirIno[kF2fsBlockSize]{};
        if (!readInodeBlock(cur.ino, dirIno)) continue;
        const uint8_t inlineFlags = dirIno[2];
        const size_t extraBytes = ((inlineFlags & kExtraAttr) != 0) ? rdLe16(dirIno + 360) : 0u;
        const size_t addrBase = 360u + std::min<size_t>(extraBytes, 256u);

        std::vector<F2fsDentry> dentries;
        if ((inlineFlags & kInlineDentry) != 0 && addrBase + 4 < 4052) {
            // Inline dentry block inside i_addr[1..]: bitmap(27) + resv(3) + entries(N*11) + names(N*8)
            const uint8_t* idb = dirIno + addrBase + 4;
            const size_t avail = 4052u - (addrBase + 4);
            const size_t maxInlineSlots = (avail > 30) ? std::min<size_t>(182u, (avail - 30) / 19u) : 0u;
            const size_t bmBytes = (maxInlineSlots + 7) / 8;
            if (maxInlineSlots > 0 && bmBytes + maxInlineSlots * 19u <= avail) {
                parseDentrySlots(idb, bmBytes, idb + bmBytes, idb + bmBytes + maxInlineSlots * 11u,
                                 maxInlineSlots, dentries);
            }
        } else {
            const size_t directCount = std::min<size_t>(64u, (addrBase < 4052u) ? (4052u - addrBase) / 4u : 0u);
            uint8_t dblk[kF2fsBlockSize]{};
            for (size_t i = 0; i < directCount; ++i) {
                const uint32_t ba = rdLe32(dirIno + addrBase + i * 4);
                if (ba == 0 || ba == 0xFFFFFFFFu || ba >= maxPartBlocks) continue;
                const uint64_t off = partitionOffsetBytes + static_cast<uint64_t>(ba) * kF2fsBlockSize;
                if (!reader.readBytes(off, kF2fsBlockSize, dblk).success) continue;
                parseDentrySlots(dblk, 27, dblk + 30, dblk + 2384, 214, dentries);
            }
        }

        for (const auto& de : dentries) {
            if (!visitedInos.insert(de.ino).second) continue;
            uint8_t childBlk[kF2fsBlockSize]{};
            if (!readInodeBlock(de.ino, childBlk)) continue;
            const uint16_t mode = rdLe16(childBlk + 0);
            const bool isDir = ((mode & 0xF000u) == 0x4000u) || (de.fileType == 2);
            const bool isReg = ((mode & 0xF000u) == 0x8000u) || (de.fileType == 1);
            const std::string fullPath = (cur.path == "/") ? ("/" + de.name) : (cur.path + "/" + de.name);
            if (isDir) {
                if (stack.size() < 2048) stack.push_back({de.ino, fullPath});
            } else if (isReg) {
                const uint64_t sz = rdLe64(childBlk + 16);
                FileRecord fr;
                fr.id = ++fileIdx;
                fr.name = de.name;
                fr.path = fullPath;
                fr.sizeBytes = sz;
                fr.mftRef = static_cast<int64_t>(de.ino);
                fr.modifiedAt = static_cast<int64_t>(rdLe64(childBlk + 40));
                fr.createdAt = static_cast<int64_t>(rdLe64(childBlk + 48));
                fr.status = 1;
                fr.confidence = 90;
                fr.category = "File";
                fr.source = "f2fs";
                extractInodeRuns(reader, partitionOffsetBytes, partitionSizeBytes, sectorSize,
                                 nat, childBlk, sz, fr.runs, fr.residentData);
                if (!fr.runs.empty()) {
                    fr.startSector = fr.runs.front().startSector;
                    fr.endSector = fr.runs.back().startSector + fr.runs.back().sectorCount;
                }
                callback(fr);
            }
        }
    }

    // Deleted / unreferenced regular inode sweep across NAT entries
    for (const auto& kv : nat) {
        if (isRunning && !isRunning->load()) break;
        const uint32_t nid = kv.first;
        if (nid != kv.second.ino) continue; // skip non-inode direct/indirect node blocks
        if (nid < 4 || visitedInos.count(nid)) continue;
        uint8_t inoBlk[kF2fsBlockSize]{};
        if (!readInodeBlock(nid, inoBlk)) continue;
        const uint16_t mode = rdLe16(inoBlk + 0);
        if ((mode & 0xF000u) != 0x8000u) continue; // regular files only
        const uint64_t sz = rdLe64(inoBlk + 16);
        if (sz == 0 || sz > partitionSizeBytes) continue;
        const uint32_t nameLen = std::min<uint32_t>(rdLe32(inoBlk + 92), 255u);
        std::string nm;
        if (nameLen > 0) nm.assign(reinterpret_cast<const char*>(inoBlk + 96), nameLen);
        if (!isSafeName(nm)) nm = "f2fs_deleted_" + std::to_string(nid) + ".bin";

        FileRecord fr;
        fr.id = ++fileIdx;
        fr.name = nm;
        fr.path = "/[Deleted]/" + nm;
        fr.sizeBytes = sz;
        fr.mftRef = static_cast<int64_t>(nid);
        fr.modifiedAt = static_cast<int64_t>(rdLe64(inoBlk + 40));
        fr.createdAt = static_cast<int64_t>(rdLe64(inoBlk + 48));
        fr.status = 0;
        fr.confidence = 60;
        fr.category = "File";
        fr.source = "f2fs_deleted";
        extractInodeRuns(reader, partitionOffsetBytes, partitionSizeBytes, sectorSize,
                         nat, inoBlk, sz, fr.runs, fr.residentData);
        if (fr.runs.empty() && fr.residentData.empty()) continue;
        if (!fr.runs.empty()) {
            fr.startSector = fr.runs.front().startSector;
            fr.endSector = fr.runs.back().startSector + fr.runs.back().sectorCount;
        }
        callback(fr);
    }

    return true;
}

} // namespace f2fs
} // namespace byteback
