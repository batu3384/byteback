// Streaming virtual disk open functions — included from vhd_source.cpp inside
// the anonymous namespace, before openVirtualDiskByteSource.

std::unique_ptr<ByteSource> openVirtualDiskByteSourceDepth(const std::string& path, std::string& err,
                                                           int depth);

// --- VMDK streaming open ----------------------------------------------------
std::unique_ptr<ByteSource> openVmdkStreaming(std::unique_ptr<ByteSource> backing,
                                              const std::string& path, std::string& err, int depth) {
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

    // Parent chain (descriptors carry parentFileNameHint).
    std::unique_ptr<ByteSource> parent;
    if (descSize > 0 && descOff > 0 && descSize < 4096 && descOff < (1ull << 22)) {
        const uint64_t descBytes = descSize * 512;
        const uint64_t descByteOff = descOff * 512;
        if (descBytes <= (64u << 10) && descByteOff < fileSize && descBytes <= fileSize - descByteOff) {
            std::vector<uint8_t> dbuf(static_cast<size_t>(descBytes));
            if (backing->read(descByteOff, dbuf.data(), dbuf.size()) &&
                descriptorHasParent(dbuf.data(), dbuf.size())) {
                if (depth >= static_cast<int>(kMaxVirtualDiskChainDepth)) {
                    err = "VMDK chain too deep";
                    return nullptr;
                }
                std::string hint;
                if (!descriptorParentHint(dbuf.data(), dbuf.size(), hint) ||
                    hint == "." || hint == ".." ||
                    hint.find('\\') != std::string::npos || hint.find('/') != std::string::npos ||
                    hint.find(':') != std::string::npos) {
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
                parent = openVirtualDiskByteSourceDepth(parentPath, perr, depth + 1);
                if (!parent) {
                    // Empty err: the in-memory extract fallback resolves small chains itself.
                    err.clear();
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

// --- QCOW2 streaming open ---------------------------------------------------
std::unique_ptr<ByteSource> openQcow2Streaming(std::unique_ptr<ByteSource> backing,
                                               const std::string& path, std::string& err, int depth) {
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
        if (depth >= static_cast<int>(kMaxVirtualDiskChainDepth)) {
            err = "QCOW2 chain too deep";
            return nullptr;
        }
        if (backLen == 0 || backLen > 255 || backOff > fileSize || backLen > fileSize - backOff) {
            err = "QCOW2 backing file invalid";
            return nullptr;
        }
        std::vector<uint8_t> bbuf(static_cast<size_t>(backLen));
        if (!backing->read(backOff, bbuf.data(), bbuf.size())) return nullptr;
        std::string hint(reinterpret_cast<const char*>(bbuf.data()), backLen);
        const auto z = hint.find('\0');
        if (z != std::string::npos) hint.resize(z);
        if (hint.empty() || hint == "." || hint == ".." ||
            hint.find('\\') != std::string::npos || hint.find('/') != std::string::npos ||
            hint.find(':') != std::string::npos) {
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
        parent = openVirtualDiskByteSourceDepth(parentPath, perr, depth + 1);
        if (!parent) {
            // Empty err: the in-memory extract fallback resolves small chains itself.
            err.clear();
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

// --- VDI streaming open -----------------------------------------------------
std::unique_ptr<ByteSource> openVdiStreaming(std::unique_ptr<ByteSource> backing,
                                             const std::string& path, std::string& err) {
    (void)path;
    (void)err;
    uint8_t hdr[400]{};
    if (!backing->read(0, hdr, sizeof(hdr))) return nullptr;
    const uint32_t type = readLe32(hdr + 76);
    const uint32_t offBmap = readLe32(hdr + 340);
    const uint32_t offData = readLe32(hdr + 344);
    const uint32_t sectorSize = readLe32(hdr + 360);
    const uint64_t diskSize = readLe64(hdr + 368);
    const uint32_t blockSize = readLe32(hdr + 376);
    const uint32_t blocks = readLe32(hdr + 384);
    // Differencing/undo images keep the in-memory parent-resolution path.
    if (type != 1 && type != 2) return nullptr;
    if (sectorSize != 512) return nullptr;
    if (diskSize == 0 || (diskSize % 512) != 0) return nullptr;
    if (blockSize < 512 || (blockSize & (blockSize - 1)) != 0 || blocks == 0) return nullptr;
    if (blocks > (16u << 20)) return nullptr; // 64 MiB BMAP sanity cap
    const uint64_t fileSize = backing->size();
    const uint64_t bmapBytes = static_cast<uint64_t>(blocks) * 4;
    if (offBmap == 0 || static_cast<uint64_t>(offBmap) > fileSize || bmapBytes > fileSize - offBmap) {
        return nullptr;
    }
    std::vector<uint8_t> bmapRaw(static_cast<size_t>(bmapBytes));
    if (!backing->read(offBmap, bmapRaw.data(), bmapRaw.size())) return nullptr;
    std::vector<uint32_t> bmap(blocks);
    for (uint32_t i = 0; i < blocks; ++i) bmap[i] = readLe32(bmapRaw.data() + static_cast<size_t>(i) * 4);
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
