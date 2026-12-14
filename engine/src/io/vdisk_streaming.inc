// Streaming virtual disk ByteSource implementations — included from
// vhd_source.cpp (shares its anonymous-namespace helpers). Each reader holds
// only its top-level allocation table plus a small LRU cache, so RAM stays
// O(1) regardless of virtual disk size.
//
// Decompression unit cache: one slot per source. Scans read sequentially, so
// the last-unit cache absorbs the repeated small reads inside one
// grain/cluster/chunk; a full decompress per read would multiply cost by the
// unit-size/read-size ratio.

namespace {

constexpr size_t kTableLruCapacity = 64;

// Fixed-capacity LRU for byte tables (VMDK grain tables, QCOW2 L2 tables).
class TableLru {
public:
    explicit TableLru(size_t cap = kTableLruCapacity) : cap_(cap ? cap : 1) {}

    const std::vector<uint8_t>* get(uint64_t key) {
        auto it = map_.find(key);
        if (it == map_.end()) return nullptr;
        order_.erase(it->second.second);
        order_.push_front(key);
        it->second.second = order_.begin();
        return &it->second.first;
    }

    void put(uint64_t key, std::vector<uint8_t> data) {
        auto it = map_.find(key);
        if (it != map_.end()) {
            order_.erase(it->second.second);
            map_.erase(it);
        }
        if (map_.size() >= cap_) {
            const uint64_t evict = order_.back();
            order_.pop_back();
            map_.erase(evict);
        }
        order_.push_front(key);
        map_.emplace(key, std::make_pair(std::move(data), order_.begin()));
    }

private:
    size_t cap_ = kTableLruCapacity;
    std::list<uint64_t> order_;
    std::unordered_map<uint64_t, std::pair<std::vector<uint8_t>, std::list<uint64_t>::iterator>> map_;
};

bool inflateZlibRaw(const uint8_t* in, size_t inLen, uint8_t* out, size_t outCap, bool rawDeflate,
                    size_t* produced) {
    z_stream zs;
    std::memset(&zs, 0, sizeof(zs));
    if (inflateInit2(&zs, rawDeflate ? -15 : 15) != Z_OK) return false;
    zs.next_in = const_cast<Bytef*>(in);
    zs.avail_in = static_cast<uInt>(inLen);
    zs.next_out = out;
    zs.avail_out = static_cast<uInt>(outCap);
    const int rc = inflate(&zs, Z_FINISH);
    if (produced) *produced = static_cast<size_t>(zs.total_out);
    inflateEnd(&zs);
    return rc == Z_STREAM_END;
}

// --- VMDK sparse / streamOptimized -----------------------------------------

class VmdkStreamingByteSource final : public ByteSource {
public:
    VmdkStreamingByteSource(std::unique_ptr<ByteSource> backing, uint64_t virtBytes,
                            uint64_t grainSectors, uint32_t gtesPerGt, std::vector<uint32_t> gd,
                            bool zipped, bool zeroGrain, std::unique_ptr<ByteSource> parent)
        : backing_(std::move(backing)),
          virtBytes_(virtBytes),
          grainBytes_(grainSectors * 512ull),
          gtesPerGt_(gtesPerGt),
          gd_(std::move(gd)),
          zipped_(zipped),
          zeroGrain_(zeroGrain),
          parent_(std::move(parent)) {}

    bool read(uint64_t offset, uint8_t* buf, size_t len) override {
        if (len == 0) return true;
        if (!buf || offset > virtBytes_ || len > virtBytes_ - offset) {
            lastErr_ = "VMDK read out of range";
            return false;
        }
        size_t done = 0;
        while (done < len) {
            const uint64_t pos = offset + done;
            const uint64_t grainIdx = pos / grainBytes_;
            const uint64_t inGrain = pos % grainBytes_;
            const size_t chunk = static_cast<size_t>(std::min<uint64_t>(len - done, grainBytes_ - inGrain));
            if (!readGrain(grainIdx, inGrain, buf + done, chunk)) return false;
            done += chunk;
        }
        return true;
    }

    uint64_t size() const override { return virtBytes_; }
    std::string lastError() const override { return lastErr_; }

private:
    bool readZeroOrParent(uint64_t pos, uint8_t* buf, size_t len) {
        if (parent_) {
            if (!parent_->read(pos, buf, len)) {
                lastErr_ = parent_->lastError();
                return false;
            }
            return true;
        }
        std::memset(buf, 0, len);
        return true;
    }

    const std::vector<uint8_t>* grainTable(uint64_t gtIdx, bool& ioErr) {
        ioErr = false;
        if (const auto* cached = gtCache_.get(gtIdx)) return cached;
        if (gtIdx >= gd_.size()) return nullptr;
        const uint32_t gtSector = gd_[static_cast<size_t>(gtIdx)];
        if (gtSector == 0) return nullptr;
        std::vector<uint8_t> table(static_cast<size_t>(gtesPerGt_) * 4, 0);
        if (!backing_->read(static_cast<uint64_t>(gtSector) * 512ull, table.data(), table.size())) {
            lastErr_ = backing_->lastError();
            ioErr = true;
            return nullptr;
        }
        gtCache_.put(gtIdx, std::move(table));
        return gtCache_.get(gtIdx);
    }

    bool readGrain(uint64_t grainIdx, uint64_t inGrain, uint8_t* buf, size_t len) {
        const uint64_t gtIdx = grainIdx / gtesPerGt_;
        const uint32_t gteIdx = static_cast<uint32_t>(grainIdx % gtesPerGt_);
        const uint64_t pos = grainIdx * grainBytes_ + inGrain;
        bool ioErr = false;
        const auto* table = grainTable(gtIdx, ioErr);
        if (ioErr) return false;
        if (!table) return readZeroOrParent(pos, buf, len);
        if (static_cast<size_t>(gteIdx) * 4 + 4 > table->size()) return readZeroOrParent(pos, buf, len);
        const uint32_t grainSector = readLe32(table->data() + static_cast<size_t>(gteIdx) * 4);
        if (grainSector == 0) return readZeroOrParent(pos, buf, len);
        if (grainSector == 1 && zeroGrain_) {
            std::memset(buf, 0, len);
            return true;
        }
        const uint64_t srcOff = static_cast<uint64_t>(grainSector) * 512ull;
        if (!zipped_) {
            if (!backing_->read(srcOff + inGrain, buf, len)) {
                lastErr_ = backing_->lastError();
                return false;
            }
            return true;
        }
        // StreamOptimized compressed grain: 32-slot LRU cache absorbs random MFT/cluster seeks.
        const std::vector<uint8_t>* cached = grainCache_.get(grainIdx);
        if (!cached) {
            uint8_t marker[12]{};
            if (!backing_->read(srcOff, marker, sizeof(marker))) {
                lastErr_ = "VMDK compressed grain marker unreadable";
                return false;
            }
            const uint32_t zlen = readLe32(marker + 8);
            if (zlen == 0 || zlen > grainBytes_ * 2) {
                lastErr_ = "VMDK compressed grain length invalid";
                return false;
            }
            std::vector<uint8_t> zbuf(zlen);
            if (!backing_->read(srcOff + 12, zbuf.data(), zlen)) {
                lastErr_ = "VMDK compressed grain data unreadable";
                return false;
            }
            std::vector<uint8_t> grain(static_cast<size_t>(grainBytes_), 0);
            size_t produced = 0;
            if (!inflateZlibRaw(zbuf.data(), zlen, grain.data(), grain.size(), false,
                                &produced)) {
                lastErr_ = "VMDK compressed grain inflate failed";
                return false;
            }
            grainCache_.put(grainIdx, std::move(grain));
            cached = grainCache_.get(grainIdx);
            if (!cached) return false;
        }
        std::memcpy(buf, cached->data() + inGrain, len);
        return true;
    }

    std::unique_ptr<ByteSource> backing_;
    uint64_t virtBytes_ = 0;
    uint64_t grainBytes_ = 0;
    uint32_t gtesPerGt_ = 0;
    std::vector<uint32_t> gd_;
    bool zipped_ = false;
    bool zeroGrain_ = false;
    std::unique_ptr<ByteSource> parent_;
    TableLru gtCache_;
    TableLru grainCache_{32};
    std::string lastErr_;
};

// --- QCOW2 ------------------------------------------------------------------

class Qcow2StreamingByteSource final : public ByteSource {
public:
    Qcow2StreamingByteSource(std::unique_ptr<ByteSource> backing, uint64_t virtBytes,
                             uint32_t clusterBits, std::vector<uint64_t> l1,
                             std::unique_ptr<ByteSource> parent)
        : backing_(std::move(backing)),
          virtBytes_(virtBytes),
          clusterBits_(clusterBits),
          cluster_(1ull << clusterBits),
          l2Entries_(cluster_ / 8),
          l1_(std::move(l1)),
          parent_(std::move(parent)) {}

    bool read(uint64_t offset, uint8_t* buf, size_t len) override {
        if (len == 0) return true;
        if (!buf || offset > virtBytes_ || len > virtBytes_ - offset) {
            lastErr_ = "QCOW2 read out of range";
            return false;
        }
        size_t done = 0;
        while (done < len) {
            const uint64_t pos = offset + done;
            const uint64_t clIdx = pos / cluster_;
            const uint64_t inCl = pos % cluster_;
            const size_t chunk = static_cast<size_t>(std::min<uint64_t>(len - done, cluster_ - inCl));
            if (!readCluster(clIdx, inCl, pos, buf + done, chunk)) return false;
            done += chunk;
        }
        return true;
    }

    uint64_t size() const override { return virtBytes_; }
    std::string lastError() const override { return lastErr_; }

private:
    bool readZeroOrParent(uint64_t pos, uint8_t* buf, size_t len) {
        if (parent_) {
            if (!parent_->read(pos, buf, len)) {
                lastErr_ = parent_->lastError();
                return false;
            }
            return true;
        }
        std::memset(buf, 0, len);
        return true;
    }

    const std::vector<uint8_t>* l2Table(uint64_t l2Off) {
        if (const auto* cached = l2Cache_.get(l2Off)) return cached;
        std::vector<uint8_t> table(static_cast<size_t>(cluster_), 0);
        if (!backing_->read(l2Off, table.data(), table.size())) return nullptr;
        l2Cache_.put(l2Off, std::move(table));
        return l2Cache_.get(l2Off);
    }

    bool readCluster(uint64_t clIdx, uint64_t inCl, uint64_t pos, uint8_t* buf, size_t len) {
        const uint64_t l1Idx = clIdx / l2Entries_;
        if (l1Idx >= l1_.size()) return readZeroOrParent(pos, buf, len);
        const uint64_t l1e = l1_[static_cast<size_t>(l1Idx)];
        const uint64_t l2Off = l1e & kQcowOffMask;
        if (l2Off == 0) return readZeroOrParent(pos, buf, len);
        const auto* l2 = l2Table(l2Off);
        if (!l2) {
            lastErr_ = "QCOW2 L2 table unreadable";
            return false;
        }
        const uint64_t l2Idx = clIdx % l2Entries_;
        if (l2Idx * 8 + 8 > l2->size()) return readZeroOrParent(pos, buf, len);
        const uint64_t l2e = readBe64(l2->data() + static_cast<size_t>(l2Idx * 8));
        if (l2e & kQcowCompressed) {
            const uint32_t cshift = 62u - (clusterBits_ - 8u);
            const uint64_t cmask = (1ull << (clusterBits_ - 8u)) - 1u;
            const uint64_t nb = ((l2e >> cshift) & cmask) + 1u;
            const uint64_t host = l2e & ((1ull << cshift) - 1u);
            const uint64_t nComp = nb * 512u - (host & 511u);
            if (host == 0 || nComp == 0 || nComp > cluster_ * 2) {
                lastErr_ = "QCOW2 compressed cluster invalid";
                return false;
            }
            if (clCacheKey_ != clIdx) {
                std::vector<uint8_t> zbuf(static_cast<size_t>(nComp));
                if (!backing_->read(host, zbuf.data(), zbuf.size())) {
                    lastErr_ = "QCOW2 compressed cluster unreadable";
                    return false;
                }
                clCache_.assign(static_cast<size_t>(cluster_), 0);
                size_t produced = 0;
                if (!inflateZlibRaw(zbuf.data(), zbuf.size(), clCache_.data(), clCache_.size(),
                                    true, &produced) || produced < cluster_) {
                    lastErr_ = "QCOW2 compressed cluster inflate failed";
                    return false;
                }
                clCacheKey_ = clIdx;
            }
            std::memcpy(buf, clCache_.data() + inCl, len);
            return true;
        }
        if (l2e & 1ull) {
            // QCOW2 v3 QCOW_OFLAG_ZERO masks backing data with zeros.
            std::memset(buf, 0, len);
            return true;
        }
        const uint64_t host = l2e & kQcowOffMask;
        if (host == 0) return readZeroOrParent(pos, buf, len);
        if (!backing_->read(host + inCl, buf, len)) {
            lastErr_ = backing_->lastError();
            return false;
        }
        return true;
    }

    std::unique_ptr<ByteSource> backing_;
    uint64_t virtBytes_ = 0;
    uint32_t clusterBits_ = 0;
    uint64_t cluster_ = 0;
    uint64_t l2Entries_ = 0;
    std::vector<uint64_t> l1_;
    std::unique_ptr<ByteSource> parent_;
    TableLru l2Cache_;
    uint64_t clCacheKey_ = UINT64_MAX;
    std::vector<uint8_t> clCache_;
    std::string lastErr_;
};

// --- VDI --------------------------------------------------------------------

class VdiStreamingByteSource final : public ByteSource {
public:
    VdiStreamingByteSource(std::unique_ptr<ByteSource> backing, uint64_t diskSize,
                           uint32_t blockSize, uint32_t offData, std::vector<uint32_t> bmap)
        : backing_(std::move(backing)),
          diskSize_(diskSize),
          blockSize_(blockSize),
          offData_(offData),
          bmap_(std::move(bmap)) {}

    bool read(uint64_t offset, uint8_t* buf, size_t len) override {
        if (len == 0) return true;
        if (!buf || offset > diskSize_ || len > diskSize_ - offset) {
            lastErr_ = "VDI read out of range";
            return false;
        }
        size_t done = 0;
        while (done < len) {
            const uint64_t pos = offset + done;
            const uint64_t blkIdx = pos / blockSize_;
            const uint64_t inBlk = pos % blockSize_;
            const size_t chunk = static_cast<size_t>(std::min<uint64_t>(len - done, blockSize_ - inBlk));
            uint32_t idx = 0xFFFFFFFFu;
            if (blkIdx < bmap_.size()) idx = bmap_[static_cast<size_t>(blkIdx)];
            if (idx == 0xFFFFFFFFu || idx == 0xFFFFFFFEu) {
                std::memset(buf + done, 0, chunk);
            } else {
                const uint64_t srcOff = static_cast<uint64_t>(offData_) +
                                        static_cast<uint64_t>(idx) * blockSize_ + inBlk;
                if (!backing_->read(srcOff, buf + done, chunk)) {
                    lastErr_ = backing_->lastError();
                    return false;
                }
            }
            done += chunk;
        }
        return true;
    }

    uint64_t size() const override { return diskSize_; }
    std::string lastError() const override { return lastErr_; }

private:
    std::unique_ptr<ByteSource> backing_;
    uint64_t diskSize_ = 0;
    uint32_t blockSize_ = 0;
    uint32_t offData_ = 0;
    std::vector<uint32_t> bmap_;
    std::string lastErr_;
};

// --- DMG (UDIF) ---------------------------------------------------------------

struct DmgStreamRun {
    uint64_t virtOff = 0; // bytes inside the volume
    uint64_t lenBytes = 0;
    uint32_t type = 0;
    uint64_t srcOff = 0; // absolute offset inside the DMG file
    uint64_t compLen = 0;
};

class DmgStreamingByteSource final : public ByteSource {
public:
    DmgStreamingByteSource(std::unique_ptr<ByteSource> backing, uint64_t virtBytes,
                           std::vector<DmgStreamRun> runs)
        : backing_(std::move(backing)), virtBytes_(virtBytes), runs_(std::move(runs)) {}

    bool read(uint64_t offset, uint8_t* buf, size_t len) override {
        if (len == 0) return true;
        if (!buf || offset > virtBytes_ || len > virtBytes_ - offset) {
            lastErr_ = "DMG read out of range";
            return false;
        }
        size_t done = 0;
        while (done < len) {
            const uint64_t pos = offset + done;
            // Linear scan of the run table; tables are small (a few hundred
            // entries) and sequential access hits the cached position.
            const DmgStreamRun* run = nullptr;
            for (const auto& r : runs_) {
                if (pos >= r.virtOff && pos < r.virtOff + r.lenBytes) {
                    run = &r;
                    break;
                }
            }
            if (!run) {
                // Gap between runs: UDIF semantics are zero-fill.
                uint64_t gapEnd = virtBytes_;
                for (const auto& r : runs_) {
                    if (r.virtOff > pos) {
                        gapEnd = r.virtOff;
                        break;
                    }
                }
                const size_t chunk = static_cast<size_t>(
                    std::min<uint64_t>(len - done, gapEnd - pos));
                std::memset(buf + done, 0, chunk);
                done += chunk;
                continue;
            }
            const uint64_t inRun = pos - run->virtOff;
            const size_t chunk = static_cast<size_t>(
                std::min<uint64_t>(len - done, run->lenBytes - inRun));
            if (run->type == 0u || run->type == kDmgZero || run->type == 0x7FFFFFFEu) {
                std::memset(buf + done, 0, chunk);
            } else if (run->type == kDmgRaw) {
                if (!backing_->read(run->srcOff + inRun, buf + done, chunk)) {
                    lastErr_ = backing_->lastError();
                    return false;
                }
            } else {
                if (!readCompressedRun(*run, inRun, buf + done, chunk)) return false;
            }
            done += chunk;
        }
        return true;
    }

    uint64_t size() const override { return virtBytes_; }
    std::string lastError() const override { return lastErr_; }

private:
    bool readCompressedRun(const DmgStreamRun& run, uint64_t inRun, uint8_t* buf, size_t len) {
        const std::vector<uint8_t>* cached = runCache_.get(run.virtOff);
        if (!cached) {
            if (run.compLen == 0 || run.compLen > (64ull << 20) || run.lenBytes > (64ull << 20)) {
                lastErr_ = "UDIF run too large to decompress";
                return false;
            }
            std::vector<uint8_t> cbuf(static_cast<size_t>(run.compLen));
            if (!backing_->read(run.srcOff, cbuf.data(), cbuf.size())) {
                lastErr_ = "UDIF run data unreadable";
                return false;
            }
            std::vector<uint8_t> dec(static_cast<size_t>(run.lenBytes), 0);
            bool ok = false;
            size_t produced = 0;
            if (run.type == kDmgZlib) {
                ok = dmgZlibInflate(cbuf.data(), cbuf.size(), dec.data(), dec.size(),
                                    &produced);
            } else if (run.type == kDmgBzip2) {
                ok = dmgBzip2Decompress(cbuf.data(), cbuf.size(), dec.data(), dec.size(),
                                        &produced);
            } else if (run.type == kDmgAdc) {
                ok = adcDecompress(cbuf.data(), cbuf.size(), dec.data(), dec.size(),
                                   &produced);
            }
            if (!ok || produced == 0) {
                lastErr_ = "UDIF run decompress failed";
                return false;
            }
            runCache_.put(run.virtOff, std::move(dec));
            cached = runCache_.get(run.virtOff);
            if (!cached) return false;
        }
        std::memcpy(buf, cached->data() + inRun, len);
        return true;
    }

    std::unique_ptr<ByteSource> backing_;
    uint64_t virtBytes_ = 0;
    std::vector<DmgStreamRun> runs_;
    TableLru runCache_{16};
    std::string lastErr_;
};

} // namespace
