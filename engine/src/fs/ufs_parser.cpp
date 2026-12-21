#include "fs/ufs_parser.h"

#include <algorithm>
#include <cstring>
#include <set>
#include <unordered_set>
#include <vector>

namespace byteback {
namespace ufs {

namespace {

uint16_t rd16(const uint8_t* p, bool be) {
    return be ? static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1])
              : static_cast<uint16_t>(p[0] | (static_cast<uint16_t>(p[1]) << 8));
}

uint32_t rd32(const uint8_t* p, bool be) {
    if (be) {
        return (static_cast<uint32_t>(p[0]) << 24) | (static_cast<uint32_t>(p[1]) << 16) |
               (static_cast<uint32_t>(p[2]) << 8) | p[3];
    }
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t rd64(const uint8_t* p, bool be) {
    uint64_t v = 0;
    if (be) {
        for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    } else {
        for (int i = 7; i >= 0; --i) v = (v << 8) | p[i];
    }
    return v;
}

bool isPow2(uint32_t v) { return v != 0 && (v & (v - 1)) == 0; }

bool parseSuperblockBuffer(const uint8_t* buf, size_t len, uint64_t sbOff, UfsSuperblock& out) {
    if (!buf || len < kSuperblockSize) return false;
    const uint32_t mLe = rd32(buf + kMagicOffset, false);
    const uint32_t mBe = rd32(buf + kMagicOffset, true);
    bool be = false;
    bool isUfs2 = false;
    if (mLe == kUfs2Magic) { be = false; isUfs2 = true; }
    else if (mLe == kUfs1Magic) { be = false; isUfs2 = false; }
    else if (mBe == kUfs2Magic) { be = true; isUfs2 = true; }
    else if (mBe == kUfs1Magic) { be = true; isUfs2 = false; }
    else return false;

    const uint32_t sblkno = rd32(buf + 8, be);
    const uint32_t cblkno = rd32(buf + 12, be);
    const uint32_t iblkno = rd32(buf + 16, be);
    const uint32_t ncg = rd32(buf + 44, be);
    const uint32_t bsize = rd32(buf + 48, be);
    const uint32_t fsize = rd32(buf + 52, be);
    const uint32_t frag = rd32(buf + 56, be);
    const uint32_t ipg = rd32(buf + 184, be);
    const uint32_t fpg = rd32(buf + 188, be);
    const uint64_t totalFrags = isUfs2 ? rd64(buf + 1088, be) : static_cast<uint64_t>(rd32(buf + 36, be));

    if (!isPow2(bsize) || !isPow2(fsize) || fsize < 512 || bsize < 4096 || bsize > 65536 ||
        fsize > bsize || frag == 0 || frag != bsize / fsize || ncg == 0 || ncg > 1000000 ||
        ipg == 0 || ipg > 1000000 || fpg == 0 || iblkno >= fpg || totalFrags == 0) {
        return false;
    }

    out.valid = true;
    out.isUfs2 = isUfs2;
    out.bigEndian = be;
    out.sbOffset = sbOff;
    out.sblkno = sblkno;
    out.cblkno = cblkno;
    out.iblkno = iblkno;
    out.ncg = ncg;
    out.bsize = bsize;
    out.fsize = fsize;
    out.frag = frag;
    out.ipg = ipg;
    out.fpg = fpg;
    out.totalFrags = totalFrags;
    size_t nlen = 0;
    while (nlen < 32 && buf[680 + nlen] != 0) ++nlen;
    out.volname.assign(reinterpret_cast<const char*>(buf + 680), nlen);
    return true;
}

struct UfsInode {
    bool valid = false;
    uint16_t mode = 0;
    int16_t nlink = 0;
    uint64_t size = 0;
    int64_t mtime = 0;
    int64_t crtime = 0;
    int64_t db[12]{};
    int64_t ib[3]{};
};

void decodeUfsInodeRaw(const uint8_t* raw, const UfsSuperblock& sb, UfsInode& out) {
    out = UfsInode{};
    out.valid = true;
    out.mode = rd16(raw + 0, sb.bigEndian);
    out.nlink = static_cast<int16_t>(rd16(raw + 2, sb.bigEndian));
    if (sb.isUfs2) {
        out.size = rd64(raw + 16, sb.bigEndian);
        out.mtime = static_cast<int64_t>(rd64(raw + 40, sb.bigEndian));
        out.crtime = static_cast<int64_t>(rd64(raw + 56, sb.bigEndian));
        for (int i = 0; i < 12; ++i) out.db[i] = static_cast<int64_t>(rd64(raw + 112 + i * 8, sb.bigEndian));
        for (int i = 0; i < 3; ++i) out.ib[i] = static_cast<int64_t>(rd64(raw + 208 + i * 8, sb.bigEndian));
    } else {
        out.size = rd64(raw + 8, sb.bigEndian);
        out.mtime = static_cast<int32_t>(rd32(raw + 24, sb.bigEndian));
        out.crtime = out.mtime;
        for (int i = 0; i < 12; ++i) out.db[i] = static_cast<int32_t>(rd32(raw + 40 + i * 4, sb.bigEndian));
        for (int i = 0; i < 3; ++i) out.ib[i] = static_cast<int32_t>(rd32(raw + 88 + i * 4, sb.bigEndian));
    }
}

bool readUfsInode(DiskReader& reader, uint64_t partOff, const UfsSuperblock& sb,
                  uint32_t ino, UfsInode& out) {
    const uint64_t totalInodes = static_cast<uint64_t>(sb.ncg) * sb.ipg;
    if (ino >= totalInodes) return false;
    const uint64_t cg = ino / sb.ipg;
    const uint64_t idx = ino % sb.ipg;
    const size_t inoSize = sb.isUfs2 ? 256u : 128u;
    const uint64_t tblOff = partOff + (cg * sb.fpg + sb.iblkno) * static_cast<uint64_t>(sb.fsize);
    const uint64_t off = tblOff + idx * inoSize;
    uint8_t raw[256]{};
    if (!readComplete(reader.readBytes(off, static_cast<uint32_t>(inoSize), raw), inoSize)) return false;

    decodeUfsInodeRaw(raw, sb, out);
    return true;
}

bool hasAnyValidBlockPtr(const UfsInode& ino, uint64_t totalFrags) {
    for (int i = 0; i < 12; ++i) {
        if (ino.db[i] > 0 && static_cast<uint64_t>(ino.db[i]) < totalFrags) return true;
    }
    for (int i = 0; i < 3; ++i) {
        if (ino.ib[i] > 0 && static_cast<uint64_t>(ino.ib[i]) < totalFrags) return true;
    }
    return false;
}

void collectInodeRuns(DiskReader& reader, uint64_t partOff, const UfsSuperblock& sb,
                      const UfsInode& ino, uint32_t sectorSize,
                      std::vector<FileRecord::DataRun>& runs) {
    if (ino.size == 0 || sb.bsize == 0 || sectorSize == 0) return;
    const uint64_t maxFrags = sb.totalFrags;
    uint64_t remaining = ino.size;

    auto pushSparse = [&](uint64_t bytes) {
        if (remaining == 0 || bytes == 0) return;
        const uint64_t want = std::min<uint64_t>(remaining, bytes);
        const uint64_t secs = (want + sectorSize - 1) / sectorSize;
        if (!runs.empty() && runs.back().startSector == UINT64_MAX &&
            (runs.back().byteCount % sectorSize) == 0) {
            runs.back().sectorCount += secs;
            runs.back().byteCount += want;
        } else {
            FileRecord::DataRun r;
            r.startSector = UINT64_MAX;
            r.sectorCount = secs;
            r.byteCount = want;
            runs.push_back(r);
        }
        remaining -= want;
    };

    auto pushBlock = [&](int64_t fragAddr) {
        if (remaining == 0) return;
        const uint64_t want = std::min<uint64_t>(remaining, sb.bsize);
        if (fragAddr > 0 && static_cast<uint64_t>(fragAddr) < maxFrags) {
            const uint64_t phys = partOff + static_cast<uint64_t>(fragAddr) * sb.fsize;
            FileRecord::DataRun r;
            r.startSector = phys / sectorSize;
            r.sectorCount = (want + sectorSize - 1) / sectorSize;
            r.byteCount = want;
            if (!runs.empty() && runs.back().startSector != UINT64_MAX &&
                runs.back().startSector + runs.back().sectorCount == r.startSector &&
                (runs.back().byteCount % sectorSize) == 0) {
                runs.back().sectorCount += r.sectorCount;
                runs.back().byteCount += r.byteCount;
            } else {
                runs.push_back(r);
            }
            remaining -= want;
        } else {
            // fragAddr == 0 (sparse hole) or out-of-range pointer: emit sparse zero run.
            pushSparse(want);
        }
    };

    for (int i = 0; i < 12 && remaining > 0; ++i) pushBlock(ino.db[i]);

    const size_t ptrSize = sb.isUfs2 ? 8u : 4u;
    const size_t ptrsPerBlock = sb.bsize / ptrSize;
    if (ptrsPerBlock == 0) return;

    auto walkIndirect = [&](int64_t indFrag, int depth, auto&& self) -> void {
        if (remaining == 0 || depth <= 0) return;
        uint64_t spanBlocks = 1;
        for (int d = 0; d < depth; ++d) {
            if (spanBlocks > UINT64_MAX / ptrsPerBlock) {
                spanBlocks = UINT64_MAX;
                break;
            }
            spanBlocks *= ptrsPerBlock;
        }
        const uint64_t spanBytes = (spanBlocks > UINT64_MAX / sb.bsize)
                                       ? UINT64_MAX
                                       : spanBlocks * sb.bsize;
        if (indFrag <= 0 || static_cast<uint64_t>(indFrag) >= maxFrags) {
            pushSparse(spanBytes);
            return;
        }
        std::vector<uint8_t> blk(sb.bsize);
        const uint64_t phys = partOff + static_cast<uint64_t>(indFrag) * sb.fsize;
        if (!readComplete(reader.readBytes(phys, sb.bsize, blk.data()), sb.bsize)) {
            pushSparse(spanBytes);
            return;
        }
        for (size_t i = 0; i < ptrsPerBlock && remaining > 0; ++i) {
            const int64_t ptr = sb.isUfs2 ? static_cast<int64_t>(rd64(blk.data() + i * 8, sb.bigEndian))
                                          : static_cast<int32_t>(rd32(blk.data() + i * 4, sb.bigEndian));
            if (depth == 1) pushBlock(ptr);
            else self(ptr, depth - 1, self);
        }
    };

    // Single (ib[0]), double (ib[1]), and triple (ib[2]) indirect blocks.
    if (remaining > 0) walkIndirect(ino.ib[0], 1, walkIndirect);
    if (remaining > 0) walkIndirect(ino.ib[1], 2, walkIndirect);
    if (remaining > 0) walkIndirect(ino.ib[2], 3, walkIndirect);
}

bool readInodeBytes(DiskReader& reader, uint64_t partOff, const UfsSuperblock& sb,
                    const UfsInode& ino, uint32_t sectorSize, size_t maxBytes,
                    std::vector<uint8_t>& out) {
    std::vector<FileRecord::DataRun> runs;
    collectInodeRuns(reader, partOff, sb, ino, sectorSize, runs);
    const size_t wantTotal = static_cast<size_t>(std::min<uint64_t>(ino.size, maxBytes));
    out.clear();
    out.reserve(wantTotal);
    for (const auto& r : runs) {
        if (out.size() >= wantTotal) break;
        const size_t take = static_cast<size_t>(std::min<uint64_t>(r.byteCount, wantTotal - out.size()));
        const size_t oldSz = out.size();
        if (r.startSector == UINT64_MAX) {
            out.resize(oldSz + take, 0);
            continue;
        }
        out.resize(oldSz + take);
        if (!readComplete(reader.readBytes(r.startSector * sectorSize, static_cast<uint32_t>(take), out.data() + oldSz), take)) {
            out.resize(oldSz);
            return false;
        }
    }
    return !out.empty();
}

} // namespace

bool probeUfsSuperblock(DiskReader& reader, uint64_t partitionOffsetBytes, UfsSuperblock& out) {
    out = UfsSuperblock{};
    uint8_t buf[kSuperblockSize]{};
    for (uint64_t sbOff : kSuperblockOffsets) {
        if (!readComplete(reader.readBytes(partitionOffsetBytes + sbOff, static_cast<uint32_t>(kSuperblockSize), buf),
                          kSuperblockSize)) {
            continue;
        }
        if (parseSuperblockBuffer(buf, sizeof(buf), sbOff, out)) {
            return true;
        }
    }
    return false;
}

bool scanUfsAt(DiskReader& reader,
               std::function<void(const FileRecord&)> callback,
               std::atomic<bool>* isRunning,
               uint64_t partitionOffsetBytes,
               uint64_t partitionSizeBytes) {
    if (!callback) return false;
    UfsSuperblock sb;
    if (!probeUfsSuperblock(reader, partitionOffsetBytes, sb)) return false;

    const uint32_t sectorSize = reader.getSectorSize() ? reader.getSectorSize() : 512u;
    const uint64_t volBytes = partitionSizeBytes ? partitionSizeBytes : (sb.totalFrags * sb.fsize);
    {
        FileRecord vol;
        vol.id = -1;
        vol.name = sb.volname.empty() ? (sb.isUfs2 ? "UFS2_Volume" : "UFS1_Volume") : sb.volname;
        vol.path = "/";
        vol.sizeBytes = static_cast<int64_t>(volBytes);
        vol.startSector = partitionOffsetBytes / sectorSize;
        vol.endSector = (partitionOffsetBytes + volBytes + sectorSize - 1) / sectorSize;
        vol.status = 1;
        vol.confidence = 92;
        vol.category = "System";
        vol.source = sb.isUfs2 ? "ufs2_volume" : "ufs1_volume";
        callback(vol);
    }

    std::unordered_set<uint32_t> visitedDirs;
    std::unordered_set<uint32_t> seenLiveInodes;
    int64_t nextId = 0;

    auto emitInode = [&](uint32_t inoNum, const UfsInode& ino, const std::string& name,
                         const std::string& fullPath, bool deleted) {
        FileRecord fr;
        fr.id = ++nextId;
        fr.mftRef = static_cast<int64_t>(inoNum);
        fr.name = name;
        fr.path = fullPath;
        fr.sizeBytes = static_cast<int64_t>(ino.size);
        fr.modifiedAt = ino.mtime;
        fr.createdAt = ino.crtime;
        const bool isDir = ((ino.mode & 0xF000u) == 0x4000u);
        if (!isDir && ino.size > 0) {
            collectInodeRuns(reader, partitionOffsetBytes, sb, ino, sectorSize, fr.runs);
            uint64_t firstPhys = 0;
            uint64_t lastEnd = 0;
            bool havePhys = false;
            for (const auto& r : fr.runs) {
                if (r.startSector == UINT64_MAX) continue;
                if (!havePhys) {
                    firstPhys = r.startSector;
                    havePhys = true;
                }
                lastEnd = r.startSector + r.sectorCount;
            }
            fr.startSector = firstPhys;
            fr.endSector = lastEnd;
        }
        fr.status = deleted ? 0 : 1;
        fr.confidence = deleted ? 65 : 94;
        fr.category = isDir ? "Directory" : "File";
        fr.source = deleted ? "ufs_deleted" : (sb.isUfs2 ? "ufs2" : "ufs1");
        callback(fr);
    };

    // Iterative directory walk starting from UFS root inode 2.
    struct DirWork { uint32_t ino; std::string path; int depth; };
    std::vector<DirWork> stack;
    stack.push_back({2u, "/", 0});
    seenLiveInodes.insert(2u);

    while (!stack.empty()) {
        if (isRunning && !isRunning->load()) break;
        DirWork cur = std::move(stack.back());
        stack.pop_back();
        if (cur.depth > 64 || !visitedDirs.insert(cur.ino).second) continue;

        UfsInode dirIno;
        if (!readUfsInode(reader, partitionOffsetBytes, sb, cur.ino, dirIno)) continue;
        if ((dirIno.mode & 0xF000u) != 0x4000u) continue;

        std::vector<uint8_t> dirData;
        if (!readInodeBytes(reader, partitionOffsetBytes, sb, dirIno, sectorSize, 4u * 1024u * 1024u, dirData)) continue;

        size_t pos = 0;
        while (pos + 8 <= dirData.size()) {
            const uint32_t dIno = rd32(dirData.data() + pos, sb.bigEndian);
            const uint16_t dRecLen = rd16(dirData.data() + pos + 4, sb.bigEndian);
            const uint8_t dType = dirData[pos + 6];
            const uint8_t dNamLen = dirData[pos + 7];
            if (dRecLen < 8 || pos + dRecLen > dirData.size()) break;

            if (dIno >= 2 && dNamLen > 0 && 8u + dNamLen <= dRecLen) {
                std::string name(reinterpret_cast<const char*>(dirData.data() + pos + 8), dNamLen);
                if (name != "." && name != "..") {
                    const std::string full = (cur.path == "/") ? ("/" + name) : (cur.path + "/" + name);
                    UfsInode child;
                    if (readUfsInode(reader, partitionOffsetBytes, sb, dIno, child)) {
                        seenLiveInodes.insert(dIno);
                        emitInode(dIno, child, name, full, false);
                        if ((child.mode & 0xF000u) == 0x4000u || dType == 4) {
                            stack.push_back({dIno, full, cur.depth + 1});
                        }
                    }
                }
            }
            // Also scan slack space inside dRecLen for unlinked directory entries
            const size_t minLive = (dIno != 0 && 8u + dNamLen <= dRecLen) ? ((8u + dNamLen + 3u) & ~size_t{3}) : 8u;
            size_t slack = pos + minLive;
            while (slack + 8 <= pos + dRecLen) {
                const uint32_t sIno = rd32(dirData.data() + slack, sb.bigEndian);
                const uint16_t sRec = rd16(dirData.data() + slack + 4, sb.bigEndian);
                const uint8_t sNam = dirData[slack + 7];
                if (sRec < 8 || slack + sRec > pos + dRecLen) break;
                if (sIno >= 3 && sNam > 0 && 8u + sNam <= sRec && !seenLiveInodes.count(sIno)) {
                    UfsInode delIno;
                    if (readUfsInode(reader, partitionOffsetBytes, sb, sIno, delIno) &&
                        delIno.size > 0 && hasAnyValidBlockPtr(delIno, sb.totalFrags)) {
                        std::string name(reinterpret_cast<const char*>(dirData.data() + slack + 8), sNam);
                        if (name != "." && name != "..") {
                            seenLiveInodes.insert(sIno);
                            const std::string full = (cur.path == "/") ? ("/" + name) : (cur.path + "/" + name);
                            emitInode(sIno, delIno, name, full, true);
                        }
                    }
                }
                slack += sRec;
            }
            pos += dRecLen;
        }
    }

    // Full deleted / unreferenced inode sweep across all cylinder groups
    // (no 65,536-inode cap), streaming each CG's inode table in bounded chunks.
    const size_t inoSize = sb.isUfs2 ? 256u : 128u;
    const uint64_t diskSize = reader.getDiskSize();
    const uint32_t chunkInodes = std::min<uint32_t>(sb.ipg, 4096u);
    std::vector<uint8_t> cgBuf(static_cast<size_t>(chunkInodes) * inoSize);
    for (uint32_t cg = 0; cg < sb.ncg; ++cg) {
        if (isRunning && !isRunning->load()) break;
        const uint64_t tblOff = partitionOffsetBytes +
                                (static_cast<uint64_t>(cg) * sb.fpg + sb.iblkno) * static_cast<uint64_t>(sb.fsize);
        if (tblOff >= diskSize) break;
        for (uint32_t idx = 0; idx < sb.ipg; idx += chunkInodes) {
            if (isRunning && !isRunning->load()) break;
            const uint32_t takeInodes = std::min<uint32_t>(chunkInodes, sb.ipg - idx);
            const uint64_t readOff = tblOff + static_cast<uint64_t>(idx) * inoSize;
            if (readOff >= diskSize) break;
            const uint32_t takeBytes = static_cast<uint32_t>(
                std::min<uint64_t>(static_cast<uint64_t>(takeInodes) * inoSize, diskSize - readOff));
            const uint32_t validInodes = takeBytes / static_cast<uint32_t>(inoSize);
            if (validInodes == 0) break;
            const uint32_t alignedBytes = validInodes * static_cast<uint32_t>(inoSize);
            if (!readComplete(reader.readBytes(readOff, alignedBytes, cgBuf.data()), alignedBytes)) continue;

            for (uint32_t i = 0; i < validInodes; ++i) {
                const uint64_t ino64 = static_cast<uint64_t>(cg) * sb.ipg + idx + i;
                if (ino64 < 3 || ino64 > UINT32_MAX) continue;
                const uint32_t ino = static_cast<uint32_t>(ino64);
                if (seenLiveInodes.count(ino)) continue;
                UfsInode d;
                decodeUfsInodeRaw(cgBuf.data() + static_cast<size_t>(i) * inoSize, sb, d);
                const bool isReg = ((d.mode & 0xF000u) == 0x8000u) || (d.mode == 0 && d.nlink == 0);
                if (!isReg || d.size == 0 || !hasAnyValidBlockPtr(d, sb.totalFrags)) continue;
                const std::string name = "ufs_inode_" + std::to_string(ino);
                emitInode(ino, d, name, "/Lost/" + name, true);
            }
        }
    }

    return true;
}

} // namespace ufs
} // namespace byteback
