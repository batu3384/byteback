// ddrescue-class 4-phase multipass rescue (RAW images only).
//
// Phase 1 copies untried ranges in large clusters and skips ahead on failure,
// phase 2 trims the edges of failed clusters sector by sector, phase 3
// scrapes the remaining interior, phase 4 optionally retries bad sectors.
// All state lives in a GNU ddrescue-compatible mapfile, so a rescue survives
// power loss and can be continued by GNU ddrescue itself.

#include "byteback_imager.h"
#include "byteback_memory.h"
#include "crypto/byteback_md5.h"
#include "crypto/byteback_sha256.h"
#include "imager/rescue_mapfile.h"
#include "recovery/path_util.h"

#include <algorithm>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <vector>

namespace byteback {

void DiskImager::setRescueOptions(bool reversePass, int maxRetries, const std::string& mapPath) {
    rescueModeEnabled_ = true;
    rescueReverse_ = reversePass;
    rescueMaxRetries_ = std::max(0, std::min(3, maxRetries));
    rescueMapPath_ = mapPath;
}

bool DiskImager::rescueSnapshot(RescueSnapshot& out, uint32_t bucketCount) {
    std::lock_guard<std::mutex> lock(rescueMutex_);
    if (!rescueActive_) return false;
    out = rescueLive_;
    if (bucketCount > 0 && out.buckets.size() > bucketCount) {
        out.buckets.resize(bucketCount);
    }
    return true;
}

namespace {

// Downsamples the map into buckets: 3 bad > 2 working > 0 untried > 1 good.
std::vector<uint8_t> heatmapBuckets(const RescueMap& map, uint32_t count, uint64_t domainSize) {
    std::vector<uint8_t> out(count, 1);
    if (domainSize == 0 || count == 0) return out;
    using S = RescueMap::Status;
    for (const auto& r : map.ranges()) {
        const uint64_t first = r.pos * count / domainSize;
        const uint64_t last = (r.pos + r.size - 1) * count / domainSize;
        uint8_t v = 0;
        switch (r.status) {
        case S::Finished: v = 1; break;
        case S::NonTried: v = 0; break;
        case S::NonTrimmed:
        case S::NonScraped: v = 2; break;
        case S::BadSector: v = 3; break;
        }
        for (uint64_t b = first; b <= last && b < count; ++b) {
            const uint8_t cur = out[static_cast<size_t>(b)];
            const bool worse = (v == 3) || (v == 2 && cur != 3) ||
                               (v == 0 && cur == 1);
            if (worse) out[static_cast<size_t>(b)] = v;
        }
    }
    return out;
}

} // namespace

void DiskImager::imagingRunRescue(DiskReader& reader, const std::string& destPath,
                                  ProgressCallback onProgress) {
    using S = RescueMap::Status;
    badSectorReads_.store(0);
    lastImageMd5_.clear();
    lastImageSha256_.clear();
    if (const uint32_t tms = readTimeoutMs_.load(); tms > 0) {
        reader.setReadTimeoutMs(tms);
    }
    auto fail = [&](const char* why) {
        (void)why;
        {
            std::lock_guard<std::mutex> lock(rescueMutex_);
            rescueActive_ = false;
        }
        if (onProgress) onProgress(0, 0);
        isRunning_ = false;
    };

    const uint64_t diskSize = reader.getDiskSize();
    uint32_t sectorSize = reader.getSectorSize();
    if (sectorSize == 0) sectorSize = 512;
    const uint64_t totalBytes = diskSize - (diskSize % sectorSize);
    const std::string partPath = destPath + ".part";
    const std::string mapPath = rescueMapPath_.empty() ? (destPath + ".map") : rescueMapPath_;

    RescueMap map(totalBytes);
    {
        std::lock_guard<std::mutex> lock(rescueMutex_);
        rescueLive_ = {};
        rescueLive_.totalBytes = totalBytes;
        rescueLive_.buckets = heatmapBuckets(map, 256, totalBytes);
        rescueActive_ = true;
    }

    // Resume gate: map + .part must both exist and agree on the domain.
    bool resume = false;
    if (allowResume_.load()) {
        RescueMap loaded;
        std::error_code ec;
        if (RescueMap::load(mapPath, loaded) &&
            std::filesystem::exists(utf8Path(partPath), ec) &&
            std::filesystem::file_size(utf8Path(partPath), ec) == totalBytes) {
            // Clamp the loaded domain onto this source: rows past the end
            // belong to another (larger) source and must not be trusted.
            RescueMap clamped(totalBytes);
            for (const auto& r : loaded.ranges()) {
                if (r.pos < totalBytes) {
                    clamped.setRange(r.pos, r.size, r.status);
                }
            }
            // Untried bytes the loaded map does not cover stay untried: the
            // clamped constructor domain is NonTried, and setRange only
            // overwrites what the loaded map actually knew.
            map = clamped;
            badSectorReads_.store(map.bytesWith(S::BadSector) / sectorSize);
            resume = true;
        }
    }

    if (!resume) {
        std::error_code ec;
        std::filesystem::remove(utf8Path(partPath), ec);
        std::filesystem::remove(utf8Path(mapPath), ec);
    }

    // Pre-size the output: untried/bad bytes read back as zeros, which is the
    // honest content for sectors never recovered. A resumed .part is already
    // full size and must not be truncated — that would wipe rescued data.
    if (!resume) {
        {
            std::ofstream create(utf8Path(partPath), std::ios::binary | std::ios::trunc);
            if (!create.is_open()) {
                fail("create/resize");
                return;
            }
        }
        std::error_code ec;
        std::filesystem::resize_file(utf8Path(partPath), totalBytes, ec);
        if (ec) {
            fail("io-open");
            return;
        }
    }

    std::fstream out(utf8Path(partPath), std::ios::binary | std::ios::in | std::ios::out);
    if (!out.is_open()) {
        fail("io-open");
        return;
    }

    uint32_t clusterBytes = 128 * 1024; // phase-1 copy cluster
    if (chunkSectorsOverride_ != 0) {
        clusterBytes = chunkSectorsOverride_ * sectorSize;
    }
    auto poolBuf = MemoryPool::getInstance().acquireBuffer(clusterBytes);
    uint8_t* buf = poolBuf->data();

    auto writeAt = [&](uint64_t pos, const uint8_t* data, uint32_t len) -> bool {
        out.seekp(static_cast<std::streamoff>(pos), std::ios::beg);
        out.write(reinterpret_cast<const char*>(data), len);
        return out.good();
    };

    auto saveMap = [&]() {
        map.saveAtomic(mapPath, 0, 1);
    };

    auto publish = [&](int phaseNum, uint64_t speedBps) {
        std::lock_guard<std::mutex> lock(rescueMutex_);
        rescueLive_.phase = phaseNum;
        rescueLive_.speedBps = speedBps;
        rescueLive_.finishedBytes = map.bytesWith(S::Finished);
        rescueLive_.buckets = heatmapBuckets(map, 256, totalBytes);
    };

    auto readChunk = [&](uint64_t pos, uint32_t len) -> bool {
        const auto res = reader.readSectors(pos, len, buf);
        return readComplete(res, len);
    };

    auto lastSave = std::chrono::steady_clock::now();
    auto lastTick = lastSave;
    uint64_t finishedAtLastTick = 0;
    uint64_t speedBps = 0;
    int phase = 1;
    auto housekeeping = [&](bool force) {
        const auto now = std::chrono::steady_clock::now();
        const auto sinceSave = std::chrono::duration_cast<std::chrono::milliseconds>(now - lastSave).count();
        if (force || sinceSave >= 1000) {
            saveMap();
            lastSave = now;
        }
        const auto sinceTick = std::chrono::duration_cast<std::chrono::milliseconds>(now - lastTick).count();
        if (force || sinceTick >= 250) {
            if (sinceTick > 0) {
                const uint64_t fin = map.bytesWith(S::Finished);
                speedBps = (fin - finishedAtLastTick) * 1000ULL / static_cast<uint64_t>(sinceTick);
                finishedAtLastTick = fin;
            }
            publish(phase, speedBps);
            if (onProgress) {
                // Mid-run ticks must never report cur == total: that pair is
                // the completion contract. A rescuing worker that has just
                // finished its last sector is still hashing/promoting.
                const uint64_t totalSectors = totalBytes / sectorSize;
                const uint64_t doneSectors = map.bytesWith(S::Finished) / sectorSize;
                onProgress(std::min(doneSectors, totalSectors > 0 ? totalSectors - 1 : 0),
                           totalSectors);
            }
            lastTick = now;
        }
    };

    // -- Phase 1: copying ---------------------------------------------------
    // Sweeps over NonTried ranges. A failed cluster becomes NonTrimmed and
    // the sweep jumps ahead exponentially (reset on success); skipped bytes
    // stay NonTried for the next sweep. Termination is guaranteed because a
    // failure strictly shrinks the untried domain.
    phase = 1;
    {
        uint64_t skip = 64 * 1024;
        constexpr uint64_t kMaxSkip = 64ull * 1024 * 1024;
        bool anyUntried = true;
        while (anyUntried && isRunning_) {
            anyUntried = false;
            uint64_t pos = rescueReverse_ ? totalBytes : 0;
            skip = 64 * 1024;
            for (;;) {
                if (!isRunning_) break;
                RescueMap::Range r{};
                bool found = false;
                if (!rescueReverse_) {
                    for (const auto& cand : map.ranges()) {
                        if (cand.status != S::NonTried) continue;
                        if (cand.pos + cand.size > pos) { r = cand; found = true; break; }
                    }
                } else {
                    const auto& ranges = map.ranges();
                    for (auto it = ranges.rbegin(); it != ranges.rend(); ++it) {
                        if (it->status != S::NonTried) continue;
                        if (it->pos < pos) { r = *it; found = true; break; }
                    }
                }
                if (!found) break;
                anyUntried = true;

                const uint64_t rEnd = r.pos + r.size;
                uint64_t cpos = rescueReverse_
                    ? (pos == totalBytes ? rEnd : std::min(pos, rEnd))
                    : std::max(pos, r.pos);
                bool jumped = false;
                for (;;) {
                    if (!isRunning_) break;
                    if (!rescueReverse_ && cpos >= rEnd) break;
                    if (rescueReverse_ && cpos <= r.pos) break;

                    uint32_t len;
                    uint64_t readPos;
                    if (!rescueReverse_) {
                        len = static_cast<uint32_t>(std::min<uint64_t>(clusterBytes, rEnd - cpos));
                        len -= len % sectorSize;
                        if (len == 0) len = sectorSize;
                        readPos = cpos;
                    } else {
                        const uint64_t room = cpos - r.pos;
                        len = static_cast<uint32_t>(std::min<uint64_t>(clusterBytes, room));
                        len -= len % sectorSize;
                        if (len == 0) {
                            if (cpos < sectorSize) break;
                            len = sectorSize;
                        }
                        readPos = cpos - len;
                    }

                    if (readChunk(readPos, len)) {
                        if (!writeAt(readPos, buf, len)) {
                            out.close();
                            fail("create/resize");
                            return;
                        }
                        map.setRange(readPos, len, S::Finished);
                        skip = 64 * 1024;
                        cpos = rescueReverse_ ? readPos : readPos + len;
                    } else {
                        map.setRange(readPos, len, S::NonTrimmed);
                        // Not counted in badSectorReads_: the cluster failure
                        // is speculative. Only trim/scrape-confirmed single
                        // sectors count as truly unreadable.
                        skip = std::min(kMaxSkip, skip * 2);
                        housekeeping(false);
                        if (!rescueReverse_) {
                            pos = readPos + len + skip;
                        } else {
                            pos = (readPos > skip) ? readPos - skip : 0;
                        }
                        jumped = true;
                        break;
                    }
                    housekeeping(false);
                }
                if (!jumped) {
                    pos = rescueReverse_ ? r.pos : rEnd;
                }
            }
        }
    }
    housekeeping(true);

    // -- Phase 2: trimming ----------------------------------------------------
    for (phase = 2; isRunning_;) {
        RescueMap::Range r{};
        if (!map.firstRangeWith(S::NonTrimmed, r)) break;
        uint64_t lead = r.pos;
        const uint64_t end = r.pos + r.size;
        while (lead < end && isRunning_) {
            if (!readChunk(lead, sectorSize)) {
                map.setRange(lead, sectorSize, S::BadSector);
                badSectorReads_.fetch_add(1);
                lead += sectorSize;
                break;
            }
            if (!writeAt(lead, buf, sectorSize)) { out.close(); fail("write-x"); return; }
            map.setRange(lead, sectorSize, S::Finished);
            lead += sectorSize;
            housekeeping(false);
        }
        uint64_t tail = end;
        while (tail > lead && isRunning_) {
            const uint64_t pos = tail - sectorSize;
            if (!readChunk(pos, sectorSize)) {
                map.setRange(pos, sectorSize, S::BadSector);
                badSectorReads_.fetch_add(1);
                tail = pos;
                break;
            }
            if (!writeAt(pos, buf, sectorSize)) { out.close(); fail("write-x"); return; }
            map.setRange(pos, sectorSize, S::Finished);
            tail = pos;
            housekeeping(false);
        }
        if (tail > lead) {
            map.setRange(lead, tail - lead, S::NonScraped);
        }
        housekeeping(true);
    }
    housekeeping(true);

    // -- Phase 3: scraping ----------------------------------------------------
    phase = 3;
    for (;;) {
        if (!isRunning_) break;
        RescueMap::Range r{};
        if (!map.firstRangeWith(S::NonScraped, r)) break;
        const uint64_t end = r.pos + r.size;
        if (!rescueReverse_) {
            for (uint64_t pos = r.pos; pos < end && isRunning_; pos += sectorSize) {
                if (readChunk(pos, sectorSize)) {
                    if (!writeAt(pos, buf, sectorSize)) { out.close(); fail("write-x"); return; }
                    map.setRange(pos, sectorSize, S::Finished);
                } else {
                    map.setRange(pos, sectorSize, S::BadSector);
                    badSectorReads_.fetch_add(1);
                }
                housekeeping(false);
            }
        } else {
            for (uint64_t tail = end; tail > r.pos && isRunning_;) {
                const uint64_t pos = tail - sectorSize;
                if (readChunk(pos, sectorSize)) {
                    if (!writeAt(pos, buf, sectorSize)) { out.close(); fail("write-x"); return; }
                    map.setRange(pos, sectorSize, S::Finished);
                } else {
                    map.setRange(pos, sectorSize, S::BadSector);
                    badSectorReads_.fetch_add(1);
                }
                tail = pos;
                housekeeping(false);
            }
        }
        housekeeping(true);
    }
    housekeeping(true);

    // -- Phase 4: retrying ----------------------------------------------------
    // Snapshot the bad ranges at pass start: a sector that still fails stays
    // BadSector in the live map, so scanning the live map here would re-find
    // the same range forever.
    phase = 4;
    for (int pass = 1; pass <= rescueMaxRetries_ && isRunning_; ++pass) {
        std::vector<RescueMap::Range> badRanges;
        for (const auto& r : map.ranges()) {
            if (r.status == S::BadSector) badRanges.push_back(r);
        }
        if (badRanges.empty()) break;
        const bool forward = (pass % 2) == 1;
        for (const auto& r : badRanges) {
            if (!isRunning_) break;
            const uint64_t end = r.pos + r.size;
            if (forward) {
                for (uint64_t pos = r.pos; pos < end && isRunning_; pos += sectorSize) {
                    // Skip sectors another range-pass already converted.
                    S cur{};
                    if (!map.statusAt(pos, cur) || cur != S::BadSector) continue;
                    if (readChunk(pos, sectorSize)) {
                        if (!writeAt(pos, buf, sectorSize)) { out.close(); fail("write-x"); return; }
                        map.setRange(pos, sectorSize, S::Finished);
                    }
                    housekeeping(false);
                }
            } else {
                for (uint64_t tail = end; tail > r.pos && isRunning_;) {
                    const uint64_t pos = tail - sectorSize;
                    tail = pos;
                    S cur{};
                    if (!map.statusAt(pos, cur) || cur != S::BadSector) continue;
                    if (readChunk(pos, sectorSize)) {
                        if (!writeAt(pos, buf, sectorSize)) { out.close(); fail("write-x"); return; }
                        map.setRange(pos, sectorSize, S::Finished);
                    }
                    housekeeping(false);
                }
            }
        }
    }
    badSectorReads_.store(map.bytesWith(S::BadSector) / sectorSize);
    housekeeping(true);

    out.flush();
    out.close();

    const bool stoppedEarly = !isRunning_ ||
        map.bytesWith(S::NonTried) > 0 || map.bytesWith(S::NonTrimmed) > 0 ||
        map.bytesWith(S::NonScraped) > 0;
    saveMap();

    if (!stoppedEarly) {
        // Final hashes stream over the completed image: out-of-order rescue
        // writes make an incremental hash meaningless. The stream must close
        // before the rename — Windows refuses to rename an open file.
        {
            std::ifstream in(utf8Path(partPath), std::ios::binary);
            if (in.is_open()) {
                crypto::Md5 md5;
                crypto::Sha256 sha;
                constexpr size_t kIo = 1024 * 1024;
                std::vector<uint8_t> ioBuf(kIo);
                while (in) {
                    in.read(reinterpret_cast<char*>(ioBuf.data()), kIo);
                    const std::streamsize got = in.gcount();
                    if (got > 0) {
                        md5.update(ioBuf.data(), static_cast<size_t>(got));
                        sha.update(ioBuf.data(), static_cast<size_t>(got));
                    }
                }
                lastImageMd5_ = md5.finalHex();
                lastImageSha256_ = sha.finalHex();
            }
        }
        {
            std::error_code ec;
            std::filesystem::rename(utf8Path(partPath), utf8Path(destPath), ec);
            if (ec) {
                std::filesystem::remove(utf8Path(destPath), ec);
                ec.clear();
                std::filesystem::rename(utf8Path(partPath), utf8Path(destPath), ec);
            }
            if (ec) {
                fail("rename");
                return;
            }
        }
    }

    lastRunStopped_.store(stoppedEarly);
    {
        std::lock_guard<std::mutex> lock(rescueMutex_);
        rescueLive_.finishedBytes = map.bytesWith(S::Finished);
        rescueLive_.buckets = heatmapBuckets(map, 256, totalBytes);
        rescueActive_ = false;
    }
    // Completion tick contract matches the sequential path: current == total
    // is always sent, even for a cancelled run — lastRunStopped marks it
    // unverified, and the .map carries the honest resume state.
    if (onProgress) onProgress(totalBytes / sectorSize, totalBytes / sectorSize);
    isRunning_ = false;
}

} // namespace byteback
