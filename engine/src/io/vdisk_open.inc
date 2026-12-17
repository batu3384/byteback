// Streaming virtual disk open functions — included from vhd_source.cpp inside
// the anonymous namespace, before openVirtualDiskByteSourceDepth.

bool sanitizeSiblingFilename(std::string& name) {
    if (name.empty() || name.size() > 255) return false;
    for (unsigned char c : name) {
        if (c < 32) return false;
    }
    if (name.size() > 2 && name[0] == '.' && (name[1] == '/' || name[1] == '\\')) {
        name.erase(0, 2);
    }
    if (name.empty() || name == "." || name == "..") return false;
    if (name.find('\\') != std::string::npos || name.find('/') != std::string::npos ||
        name.find(':') != std::string::npos) {
        return false;
    }
    return true;
}

bool parseUint64Decimal(const std::string& s, uint64_t& out) {
    if (s.empty()) return false;
    uint64_t v = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        const uint64_t d = static_cast<uint64_t>(c - '0');
        if (v > (UINT64_MAX - d) / 10ull) return false;
        v = v * 10ull + d;
    }
    out = v;
    return true;
}

class OffsetSliceByteSource final : public ByteSource {
public:
    OffsetSliceByteSource(std::shared_ptr<ByteSource> base, uint64_t baseOffset, uint64_t sliceSize)
        : base_(std::move(base)), baseOffset_(baseOffset), sliceSize_(sliceSize) {}

    bool read(uint64_t offset, uint8_t* buf, size_t len) override {
        if (len == 0) return true;
        if (!buf || offset > sliceSize_ || len > sliceSize_ - offset) {
            lastErr_ = "slice read out of range";
            return false;
        }
        if (!base_->read(baseOffset_ + offset, buf, len)) {
            lastErr_ = base_->lastError();
            return false;
        }
        return true;
    }

    uint64_t size() const override { return sliceSize_; }
    std::string lastError() const override { return lastErr_; }

private:
    std::shared_ptr<ByteSource> base_;
    uint64_t baseOffset_ = 0;
    uint64_t sliceSize_ = 0;
    std::string lastErr_;
};

// --- VMDK sparse / streamOptimized streaming open ---------------------------
std::unique_ptr<ByteSource> openVmdkStreaming(std::unique_ptr<ByteSource> backing,
                                              const std::string& path, std::string& err,
                                              std::vector<std::string>& visited,
                                              std::unique_ptr<ByteSource> externalParent = nullptr) {
    uint8_t hdr[512]{};
    if (!backing->read(0, hdr, sizeof(hdr))) return nullptr;
    const uint32_t version = readLe32(hdr + 4);
    const uint32_t flags = readLe32(hdr + 8);
    const uint64_t capacity = readLe64(hdr + 12);
    const uint64_t grainSize = readLe64(hdr + 20);
    const uint64_t descOff = readLe64(hdr + 28);
    const uint64_t descSize = readLe64(hdr + 36);
    const uint32_t gtesPerGt = readLe32(hdr + 44);
    uint64_t gdOff = readLe64(hdr + 56);
    const uint16_t compress = readLe16(hdr + 77);
    if (version < 1 || version > 3 || compress > 1) return nullptr;
    const bool zipped = ((flags & (1u << 16)) != 0) || compress != 0;
    if (capacity == 0 || grainSize == 0 || grainSize > 2048 || (grainSize & (grainSize - 1)) != 0) {
        return nullptr;
    }
    if (gtesPerGt == 0 || gtesPerGt > 512) return nullptr;
    if (capacity > UINT64_MAX / 512) return nullptr;
    const uint64_t virtBytes = capacity * 512;
    const uint64_t fileSize = backing->size();

    // Parent chain (either provided by an outer text descriptor or embedded descriptor).
    std::unique_ptr<ByteSource> parent = std::move(externalParent);
    if (parent) {
        if (parent->size() < virtBytes) {
            err = "VMDK parent virtual size mismatch";
            return nullptr;
        }
    } else if (descSize > 0 && descOff > 0 && descSize < 4096 && descOff < (1ull << 22)) {
        const uint64_t descBytes = descSize * 512;
        const uint64_t descByteOff = descOff * 512;
        if (descBytes <= (64u << 10) && descByteOff < fileSize && descBytes <= fileSize - descByteOff) {
            std::vector<uint8_t> dbuf(static_cast<size_t>(descBytes));
            if (backing->read(descByteOff, dbuf.data(), dbuf.size()) &&
                descriptorHasParent(dbuf.data(), dbuf.size())) {
                std::string hint;
                if (!descriptorParentHint(dbuf.data(), dbuf.size(), hint) ||
                    !sanitizeSiblingFilename(hint)) {
                    err = "VMDK parentFileNameHint invalid";
                    return nullptr;
                }
                const std::string parentPath =
                    pathToUtf8(utf8Path(path).parent_path() / utf8Path(hint));
                if (parentPath.empty() || isHttpUrl(parentPath) || parentPath == path) {
                    err = "VMDK parent path invalid";
                    return nullptr;
                }
                std::string perr;
                parent = openVirtualDiskByteSourceDepth(parentPath, perr, visited, nullptr);
                if (!parent) {
                    err = perr.empty() ? "VMDK parent image could not be opened" : perr;
                    return nullptr;
                }
                if (parent->size() < virtBytes) {
                    err = "VMDK parent virtual size mismatch";
                    return nullptr;
                }
            }
        }
    }

    const uint64_t numGrains = (capacity + grainSize - 1) / grainSize;
    const uint64_t numGts = (numGrains + gtesPerGt - 1) / gtesPerGt;
    if (numGts == 0 || numGts > (4u << 20)) return nullptr;
    // GD_AT_END (streamOptimized): real header copy sits in trailing sectors.
    if (gdOff == UINT64_MAX) {
        for (uint64_t back = 512; back <= 2048 && back <= fileSize; back += 512) {
            uint8_t ftr[512]{};
            if (!backing->read(fileSize - back, ftr, sizeof(ftr))) continue;
            if (std::memcmp(ftr, "KDMV", 4) == 0) {
                const uint64_t ftrGd = readLe64(ftr + 56);
                if (ftrGd > 0 && ftrGd != UINT64_MAX) {
                    gdOff = ftrGd;
                    break;
                }
            }
        }
    }
    if (gdOff == 0 || gdOff == UINT64_MAX || gdOff > UINT64_MAX / 512) return nullptr;
    const uint64_t gdByteOff = gdOff * 512;
    const uint64_t gdBytes = numGts * 4;
    if (gdByteOff > fileSize || gdBytes > fileSize - gdByteOff) return nullptr;
    std::vector<uint8_t> gdRaw(static_cast<size_t>(gdBytes));
    if (!backing->read(gdByteOff, gdRaw.data(), gdRaw.size())) return nullptr;
    std::vector<uint32_t> gd(static_cast<size_t>(numGts));
    for (size_t i = 0; i < gd.size(); ++i) gd[i] = readLe32(gdRaw.data() + i * 4);
    const bool zeroGrain = (flags & (1u << 17)) != 0;
    return std::make_unique<VmdkStreamingByteSource>(std::move(backing), virtBytes, grainSize,
                                                     gtesPerGt, std::move(gd), zipped, zeroGrain,
                                                     std::move(parent));
}

// --- VMware Text-Descriptor VMDK streaming open -----------------------------
struct VmdkDescriptorExtent {
    uint64_t virtStart = 0;
    uint64_t virtBytes = 0;
    uint64_t fileOffset = 0;
    std::unique_ptr<ByteSource> source;
    bool isZero = false;
};

class VmdkDescriptorByteSource final : public ByteSource {
public:
    VmdkDescriptorByteSource(std::vector<VmdkDescriptorExtent> extents, uint64_t totalVirtBytes)
        : extents_(std::move(extents)), totalVirtBytes_(totalVirtBytes) {}

    bool read(uint64_t offset, uint8_t* buf, size_t len) override {
        if (len == 0) return true;
        if (!buf || offset > totalVirtBytes_ || len > totalVirtBytes_ - offset) {
            lastErr_ = "VMDK descriptor read out of range";
            return false;
        }
        size_t done = 0;
        while (done < len) {
            const uint64_t pos = offset + done;
            auto it = std::upper_bound(
                extents_.begin(), extents_.end(), pos,
                [](uint64_t p, const VmdkDescriptorExtent& e) { return p < e.virtStart; });
            if (it == extents_.begin()) {
                lastErr_ = "VMDK extent lookup failed";
                return false;
            }
            --it;
            const uint64_t inExt = pos - it->virtStart;
            if (inExt >= it->virtBytes) {
                lastErr_ = "VMDK extent gap";
                return false;
            }
            const size_t chunk = static_cast<size_t>(
                std::min<uint64_t>(len - done, it->virtBytes - inExt));
            if (it->isZero || !it->source) {
                std::memset(buf + done, 0, chunk);
            } else {
                if (!it->source->read(it->fileOffset + inExt, buf + done, chunk)) {
                    lastErr_ = it->source->lastError();
                    return false;
                }
            }
            done += chunk;
        }
        return true;
    }

    uint64_t size() const override { return totalVirtBytes_; }
    std::string lastError() const override { return lastErr_; }

private:
    std::vector<VmdkDescriptorExtent> extents_;
    uint64_t totalVirtBytes_ = 0;
    std::string lastErr_;
};

std::unique_ptr<ByteSource> openVmdkDescriptorStreaming(std::unique_ptr<ByteSource> backing,
                                                        const std::string& path, std::string& err,
                                                        std::vector<std::string>& visited) {
    const uint64_t fileSize = backing->size();
    if (fileSize == 0 || fileSize > (64u << 10)) {
        err = "VMDK descriptor too large";
        return nullptr;
    }
    std::vector<uint8_t> raw(static_cast<size_t>(fileSize));
    if (!backing->read(0, raw.data(), raw.size())) {
        err = "VMDK descriptor read failed";
        return nullptr;
    }
    size_t textStart = 0;
    if (raw.size() >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF) {
        textStart = 3;
    }
    const std::string text(reinterpret_cast<const char*>(raw.data() + textStart),
                           raw.size() - textStart);
    if (text.compare(0, 21, "# Disk DescriptorFile") != 0) {
        return nullptr;
    }

    struct ParsedExtent {
        uint64_t virtStart = 0;
        uint64_t virtBytes = 0;
        uint64_t offsetBytes = 0;
        std::string type;
        std::string filename;
        bool isZero = false;
    };
    std::vector<ParsedExtent> parsed;
    uint64_t totalVirtBytes = 0;
    std::string createType;

    size_t lineStart = 0;
    while (lineStart < text.size()) {
        size_t lineEnd = text.find('\n', lineStart);
        if (lineEnd == std::string::npos) lineEnd = text.size();
        std::string line = text.substr(lineStart, lineEnd - lineStart);
        lineStart = (lineEnd < text.size()) ? lineEnd + 1 : text.size();
        if (!line.empty() && line.back() == '\r') line.pop_back();

        size_t p = 0;
        while (p < line.size() && (line[p] == ' ' || line[p] == '\t')) ++p;
        if (p >= line.size() || line[p] == '#') continue;
        line.erase(0, p);
        while (!line.empty() && (line.back() == ' ' || line.back() == '\t')) line.pop_back();
        if (line.empty()) continue;

        if (line.compare(0, 11, "createType=") == 0) {
            std::string val = line.substr(11);
            if (val.size() >= 2 && val.front() == '"' && val.back() == '"') {
                val = val.substr(1, val.size() - 2);
            }
            createType = val;
            continue;
        }

        // Parse extent line: <access> <sectors> <type> ["<filename>" [<offset>]]
        auto readToken = [&](size_t& pos) -> std::string {
            while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) ++pos;
            const size_t start = pos;
            while (pos < line.size() && line[pos] != ' ' && line[pos] != '\t') ++pos;
            return line.substr(start, pos - start);
        };
        size_t pos = 0;
        const std::string access = readToken(pos);
        if (access != "RW" && access != "RDONLY" && access != "NOACCESS") continue;

        const std::string secTok = readToken(pos);
        const std::string typeTok = readToken(pos);
        uint64_t sectors = 0;
        if (!parseUint64Decimal(secTok, sectors) || sectors == 0 || sectors > UINT64_MAX / 512ull) {
            err = "VMDK extent sector count invalid";
            return nullptr;
        }
        const uint64_t extBytes = sectors * 512ull;
        if (extBytes > UINT64_MAX - totalVirtBytes) {
            err = "VMDK descriptor virtual size overflow";
            return nullptr;
        }
        if (parsed.size() >= 4096) {
            err = "VMDK descriptor has too many extents";
            return nullptr;
        }

        ParsedExtent pe;
        pe.virtStart = totalVirtBytes;
        pe.virtBytes = extBytes;
        pe.type = typeTok;

        if (access == "NOACCESS" || typeTok == "ZERO") {
            pe.isZero = true;
            parsed.push_back(std::move(pe));
            totalVirtBytes += extBytes;
            continue;
        }
        if (typeTok != "FLAT" && typeTok != "VMFS" && typeTok != "SPARSE" &&
            typeTok != "VMFSSPARSE") {
            err = "unsupported VMDK extent type";
            return nullptr;
        }

        while (pos < line.size() && (line[pos] == ' ' || line[pos] == '\t')) ++pos;
        if (pos >= line.size() || line[pos] != '"') {
            err = "VMDK extent filename missing";
            return nullptr;
        }
        const size_t qEnd = line.find('"', pos + 1);
        if (qEnd == std::string::npos) {
            err = "VMDK extent filename unterminated";
            return nullptr;
        }
        std::string fname = line.substr(pos + 1, qEnd - (pos + 1));
        if (!sanitizeSiblingFilename(fname)) {
            err = "VMDK extent filename invalid";
            return nullptr;
        }
        pe.filename = std::move(fname);
        pos = qEnd + 1;
        const std::string offTok = readToken(pos);
        if (!offTok.empty()) {
            uint64_t offSec = 0;
            if (!parseUint64Decimal(offTok, offSec) || offSec > UINT64_MAX / 512ull) {
                err = "VMDK extent offset invalid";
                return nullptr;
            }
            if ((typeTok == "SPARSE" || typeTok == "VMFSSPARSE") && offSec != 0) {
                err = "VMDK sparse extent non-zero offset unsupported";
                return nullptr;
            }
            pe.offsetBytes = offSec * 512ull;
        }

        parsed.push_back(std::move(pe));
        totalVirtBytes += extBytes;
    }

    if (createType == "vmfsRaw" || createType == "vmfsRawDeviceMap" ||
        createType == "vmfsPassthroughRawDeviceMap" || createType == "fullDevice" ||
        createType == "partitionedDevice") {
        err = "unsupported VMDK createType";
        return nullptr;
    }
    if (parsed.empty() || totalVirtBytes == 0) {
        err = "VMDK descriptor has no extents";
        return nullptr;
    }

    // Optional parent disk chain declared by the text descriptor.
    std::shared_ptr<ByteSource> sharedParent;
    if (descriptorHasParent(reinterpret_cast<const uint8_t*>(text.data()), text.size())) {
        std::string hint;
        if (!descriptorParentHint(reinterpret_cast<const uint8_t*>(text.data()), text.size(), hint) ||
            !sanitizeSiblingFilename(hint)) {
            err = "VMDK parentFileNameHint invalid";
            return nullptr;
        }
        const std::string parentPath =
            pathToUtf8(utf8Path(path).parent_path() / utf8Path(hint));
        if (parentPath.empty() || isHttpUrl(parentPath) || parentPath == path) {
            err = "VMDK parent path invalid";
            return nullptr;
        }
        std::string perr;
        auto parentSrc = openVirtualDiskByteSourceDepth(parentPath, perr, visited, nullptr);
        if (!parentSrc) {
            err = perr.empty() ? "VMDK parent image could not be opened" : perr;
            return nullptr;
        }
        if (parentSrc->size() < totalVirtBytes) {
            err = "VMDK parent virtual size mismatch";
            return nullptr;
        }
        sharedParent = std::move(parentSrc);
    }

    std::vector<VmdkDescriptorExtent> opened;
    opened.reserve(parsed.size());
    const auto descDir = utf8Path(path).parent_path();
    for (const auto& pe : parsed) {
        VmdkDescriptorExtent ext;
        ext.virtStart = pe.virtStart;
        ext.virtBytes = pe.virtBytes;
        ext.fileOffset = pe.offsetBytes;
        ext.isZero = pe.isZero;
        if (pe.isZero) {
            opened.push_back(std::move(ext));
            continue;
        }
        const std::string extPath = pathToUtf8(descDir / utf8Path(pe.filename));
        if (extPath.empty() || isHttpUrl(extPath) || extPath == path) {
            err = "VMDK extent path invalid";
            return nullptr;
        }
        std::string ioErr;
        auto extBacking = openFileByteSource(extPath, ioErr);
        if (!extBacking) {
            err = "VMDK extent file could not be opened";
            return nullptr;
        }
        if (pe.type == "FLAT" || pe.type == "VMFS") {
            const uint64_t extFileSize = extBacking->size();
            if (pe.offsetBytes > extFileSize || pe.virtBytes > extFileSize - pe.offsetBytes) {
                err = "VMDK flat extent truncated";
                return nullptr;
            }
            ext.source = std::move(extBacking);
        } else {
            uint8_t kdmv[4]{};
            if (extBacking->size() < 512 || !extBacking->read(0, kdmv, sizeof(kdmv)) ||
                std::memcmp(kdmv, "KDMV", 4) != 0) {
                err = "VMDK sparse extent header invalid";
                return nullptr;
            }
            std::unique_ptr<ByteSource> sliceParent;
            if (sharedParent) {
                sliceParent = std::make_unique<OffsetSliceByteSource>(sharedParent, pe.virtStart,
                                                                      pe.virtBytes);
            }
            std::string extErr;
            auto sparseSrc = openVmdkStreaming(std::move(extBacking), extPath, extErr, visited,
                                               std::move(sliceParent));
            if (!sparseSrc) {
                err = extErr.empty() ? "VMDK sparse extent invalid" : extErr;
                return nullptr;
            }
            if (sparseSrc->size() < pe.virtBytes) {
                err = "VMDK sparse extent capacity mismatch";
                return nullptr;
            }
            ext.fileOffset = 0;
            ext.source = std::move(sparseSrc);
        }
        opened.push_back(std::move(ext));
    }

    return std::make_unique<VmdkDescriptorByteSource>(std::move(opened), totalVirtBytes);
}

// --- QCOW2 streaming open ---------------------------------------------------
std::unique_ptr<ByteSource> openQcow2Streaming(std::unique_ptr<ByteSource> backing,
                                               const std::string& path, std::string& err,
                                               std::vector<std::string>& visited) {
    uint8_t hdr[80]{};
    if (!backing->read(0, hdr, sizeof(hdr))) return nullptr;
    const uint32_t version = readBe32(hdr + 4);
    if (version != 2 && version != 3) return nullptr;
    const uint64_t backOff = readBe64(hdr + 8);
    const uint32_t backLen = readBe32(hdr + 16);
    const uint32_t clusterBits = readBe32(hdr + 20);
    const uint64_t virt = readBe64(hdr + 24);
    const uint32_t crypt = readBe32(hdr + 32);
    const uint32_t l1Size = readBe32(hdr + 36);
    const uint64_t l1Off = readBe64(hdr + 40);
    const uint32_t nSnap = readBe32(hdr + 60);
    if (crypt != 0 || nSnap != 0) return nullptr;
    if (clusterBits < 9 || clusterBits > 21) return nullptr;
    if (virt == 0 || (virt % 512) != 0) return nullptr;
    if (version >= 3 && readBe64(hdr + 72) != 0) return nullptr; // incompatible features
    const uint64_t fileSize = backing->size();

    std::unique_ptr<ByteSource> parent;
    if (backOff != 0 || backLen != 0) {
        if (backLen == 0 || backLen > 255 || backOff > fileSize || backLen > fileSize - backOff) {
            err = "QCOW2 backing file invalid";
            return nullptr;
        }
        std::vector<uint8_t> bbuf(static_cast<size_t>(backLen));
        if (!backing->read(backOff, bbuf.data(), bbuf.size())) return nullptr;
        std::string hint(reinterpret_cast<const char*>(bbuf.data()), backLen);
        const auto z = hint.find('\0');
        if (z != std::string::npos) hint.resize(z);
        if (!sanitizeSiblingFilename(hint)) {
            err = "QCOW2 backing file name invalid";
            return nullptr;
        }
        const std::string parentPath =
            pathToUtf8(utf8Path(path).parent_path() / utf8Path(hint));
        if (parentPath.empty() || isHttpUrl(parentPath) || parentPath == path) {
            err = "QCOW2 backing path invalid";
            return nullptr;
        }
        std::string perr;
        parent = openVirtualDiskByteSourceDepth(parentPath, perr, visited, nullptr);
        if (!parent) {
            err = perr.empty() ? "QCOW2 backing image could not be opened" : perr;
            return nullptr;
        }
        if (parent->size() < virt) {
            err = "QCOW2 backing virtual size mismatch";
            return nullptr;
        }
    }

    const uint64_t l1Bytes = static_cast<uint64_t>(l1Size) * 8;
    if (l1Size == 0 || l1Size > 4096 || l1Off > fileSize || l1Bytes > fileSize - l1Off) return nullptr;
    std::vector<uint8_t> l1Raw(static_cast<size_t>(l1Bytes));
    if (!backing->read(l1Off, l1Raw.data(), l1Raw.size())) return nullptr;
    std::vector<uint64_t> l1(l1Size);
    for (uint32_t i = 0; i < l1Size; ++i) l1[i] = readBe64(l1Raw.data() + static_cast<size_t>(i) * 8);
    return std::make_unique<Qcow2StreamingByteSource>(std::move(backing), virt, clusterBits,
                                                      std::move(l1), std::move(parent));
}

// --- VDI streaming open (Fixed, Dynamic, Undo type 3, Differencing type 4) --
class DifferencingVdiStreamingByteSource final : public ByteSource {
public:
    DifferencingVdiStreamingByteSource(std::unique_ptr<ByteSource> backing, uint64_t diskSize,
                                       uint32_t blockSize, uint32_t offData,
                                       std::vector<uint32_t> bmap,
                                       std::unique_ptr<ByteSource> parent)
        : backing_(std::move(backing)),
          diskSize_(diskSize),
          blockSize_(blockSize),
          offData_(offData),
          bmap_(std::move(bmap)),
          parent_(std::move(parent)) {}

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
            const size_t chunk = static_cast<size_t>(
                std::min<uint64_t>(len - done, blockSize_ - inBlk));
            uint32_t idx = 0xFFFFFFFFu;
            if (blkIdx < bmap_.size()) idx = bmap_[static_cast<size_t>(blkIdx)];
            if (idx == 0xFFFFFFFFu || idx == 0xFFFFFFFEu) {
                if (parent_) {
                    if (!parent_->read(pos, buf + done, chunk)) {
                        lastErr_ = parent_->lastError();
                        return false;
                    }
                } else {
                    std::memset(buf + done, 0, chunk);
                }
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
    std::unique_ptr<ByteSource> parent_;
    std::string lastErr_;
};

std::unique_ptr<ByteSource> openVdiStreaming(std::unique_ptr<ByteSource> backing,
                                             const std::string& path, std::string& err,
                                             std::vector<std::string>& visited) {
    uint8_t hdr[448]{};
    if (!backing->read(0, hdr, sizeof(hdr))) return nullptr;
    const uint32_t type = readLe32(hdr + 76);
    const uint32_t offBmap = readLe32(hdr + 340);
    const uint32_t offData = readLe32(hdr + 344);
    const uint32_t sectorSize = readLe32(hdr + 360);
    const uint64_t diskSize = readLe64(hdr + 368);
    const uint32_t blockSize = readLe32(hdr + 376);
    const uint32_t blocks = readLe32(hdr + 384);
    if (type != 1 && type != 2 && type != 3 && type != 4) return nullptr;
    if (sectorSize != 512) return nullptr;
    if (diskSize == 0 || (diskSize % 512) != 0) return nullptr;
    if (blockSize < 512 || (blockSize & (blockSize - 1)) != 0 || blocks == 0) return nullptr;
    if (blocks > (16u << 20)) return nullptr; // 64 MiB BMAP sanity cap
    const uint64_t fileSize = backing->size();
    const uint64_t bmapBytes = static_cast<uint64_t>(blocks) * 4;
    if (offBmap == 0 || static_cast<uint64_t>(offBmap) > fileSize || bmapBytes > fileSize - offBmap) {
        return nullptr;
    }

    std::unique_ptr<ByteSource> parent;
    if (type == 3 || type == 4) {
        bool hasLinkageUuid = false;
        for (size_t i = 0; i < 16; ++i) {
            if (hdr[424 + i] != 0) {
                hasLinkageUuid = true;
                break;
            }
        }
        std::string parentPath;
        std::string findErr;
        bool foundParent = false;
        // Real VirtualBox VDI 1.1 stores parent UUID (uuidLinkage) at +424;
        // legacy fixtures store it at +408. Try +424 first when non-zero.
        if (hasLinkageUuid) {
            foundParent = findVdiParentPath(path, hdr + 424, parentPath, findErr);
        }
        if (!foundParent) {
            foundParent = findVdiParentPath(path, hdr + 408, parentPath, findErr);
        }
        if (!foundParent) {
            err = findErr.empty() ? "VDI parent image not found" : findErr;
            return nullptr;
        }
        if (isHttpUrl(parentPath) || parentPath == path) {
            err = "VDI parent path invalid";
            return nullptr;
        }
        std::string perr;
        parent = openVirtualDiskByteSourceDepth(parentPath, perr, visited, nullptr);
        if (!parent) {
            err = perr.empty() ? "VDI parent image could not be opened" : perr;
            return nullptr;
        }
        if (parent->size() != diskSize) {
            err = "VDI parent virtual size mismatch";
            return nullptr;
        }
    }

    std::vector<uint8_t> bmapRaw(static_cast<size_t>(bmapBytes));
    if (!backing->read(offBmap, bmapRaw.data(), bmapRaw.size())) return nullptr;
    std::vector<uint32_t> bmap(blocks);
    for (uint32_t i = 0; i < blocks; ++i) {
        const uint32_t idx = readLe32(bmapRaw.data() + static_cast<size_t>(i) * 4);
        bmap[i] = idx;
        if (idx == 0xFFFFFFFFu || idx == 0xFFFFFFFEu) continue;
        const uint64_t virtOff = static_cast<uint64_t>(i) * blockSize;
        if (virtOff >= diskSize) continue;
        const uint64_t chunk = std::min<uint64_t>(blockSize, diskSize - virtOff);
        const uint64_t srcOff = static_cast<uint64_t>(offData) +
                                static_cast<uint64_t>(idx) * blockSize;
        if (srcOff > fileSize || chunk > fileSize - srcOff) {
            err = "VDI data block out of range";
            return nullptr;
        }
    }
    if (parent) {
        return std::make_unique<DifferencingVdiStreamingByteSource>(
            std::move(backing), diskSize, blockSize, offData, std::move(bmap), std::move(parent));
    }
    return std::make_unique<VdiStreamingByteSource>(std::move(backing), diskSize, blockSize, offData,
                                                    std::move(bmap));
}

// --- DMG streaming open -----------------------------------------------------
std::unique_ptr<ByteSource> openDmgStreaming(std::unique_ptr<ByteSource> backing, std::string& err) {
    const uint64_t fileSize = backing->size();
    if (fileSize < kDmgKoly) return nullptr;
    uint8_t k[kDmgKoly]{};
    if (!backing->read(fileSize - kDmgKoly, k, kDmgKoly)) return nullptr;
    if (readBe32(k + 4) != 4 || readBe32(k + 8) != kDmgKoly) return nullptr;
    const uint64_t dataOff = readBe64(k + 24);
    const uint64_t dataLen = readBe64(k + 32);
    const uint64_t xmlOff = readBe64(k + 216);
    const uint64_t xmlLen = readBe64(k + 224);
    const uint64_t sectors = readBe64(k + 492);
    if (sectors == 0 || sectors > (1ull << 32)) return nullptr;
    if (dataOff > fileSize || dataLen > fileSize - dataOff) return nullptr;
    if (xmlOff > fileSize || xmlLen == 0 || xmlLen > (8u << 20) || xmlLen > fileSize - xmlOff) {
        return nullptr;
    }
    std::vector<uint8_t> xbuf(static_cast<size_t>(xmlLen));
    if (!backing->read(xmlOff, xbuf.data(), xbuf.size())) return nullptr;
    const std::string xml(reinterpret_cast<const char*>(xbuf.data()), xbuf.size());
    if (xml.find("CEncryptedEncoding") != std::string::npos ||
        xml.find("encrypted-encoding") != std::string::npos) {
        err = "encrypted UDIF not supported";
        return nullptr;
    }
    const auto blkx = xml.find("<key>blkx</key>");
    if (blkx == std::string::npos) return nullptr;
    const auto arrayEnd = xml.find("</array>", blkx);
    if (arrayEnd == std::string::npos) return nullptr;

    std::vector<DmgStreamRun> runs;
    size_t search = blkx;
    bool any = false;
    while (search < arrayEnd) {
        const auto ds = xml.find("<data>", search);
        if (ds == std::string::npos || ds >= arrayEnd) break;
        const auto de = xml.find("</data>", ds);
        if (de == std::string::npos || de >= arrayEnd) break;
        search = de + 7;
        std::vector<uint8_t> mish;
        if (!dmgB64Dec(xml.substr(ds + 6, de - (ds + 6)), mish) ||
            mish.size() < kDmgMishHdr + kDmgRun) {
            continue;
        }
        if (std::memcmp(mish.data(), "mish", 4) != 0) continue;
        const uint32_t nRuns = readBe32(mish.data() + 200);
        if (nRuns == 0 || nRuns > 4096) continue;
        if (kDmgMishHdr + static_cast<uint64_t>(nRuns) * kDmgRun > mish.size()) continue;
        const uint64_t chunkStart = readBe64(mish.data() + 8);
        const uint64_t mishDataOff = readBe64(mish.data() + 24);
        for (uint32_t i = 0; i < nRuns; ++i) {
            const uint8_t* run = mish.data() + kDmgMishHdr + i * kDmgRun;
            const uint32_t type = readBe32(run);
            if (type == kDmgTerm) break;
            const uint64_t sec0 = readBe64(run + 8);
            const uint64_t nsec = readBe64(run + 16);
            const uint64_t cOff = readBe64(run + 24);
            const uint64_t cLen = readBe64(run + 32);
            if (nsec == 0) continue;
            if (nsec > sectors || chunkStart > sectors || sec0 > sectors - chunkStart) continue;
            DmgStreamRun r;
            r.virtOff = (chunkStart + sec0) * 512;
            r.lenBytes = nsec * 512;
            r.type = type;
            r.srcOff = dataOff + mishDataOff + cOff;
            r.compLen = cLen;
            if (r.srcOff > fileSize || cLen > fileSize - r.srcOff) continue;
            runs.push_back(r);
            if (type != 0u && type != kDmgZero && type != 0x7FFFFFFEu) any = true;
        }
    }
    if (!any) return nullptr;
    std::sort(runs.begin(), runs.end(),
              [](const DmgStreamRun& a, const DmgStreamRun& b) { return a.virtOff < b.virtOff; });
    return std::make_unique<DmgStreamingByteSource>(std::move(backing), sectors * 512,
                                                    std::move(runs));
}
