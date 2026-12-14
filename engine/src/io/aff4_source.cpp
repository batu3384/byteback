#include "io/aff4_source.h"

#include "byteback_io.h"
#include "recovery/path_util.h"

#include <lz4.h>
#include <zlib.h>

#include <algorithm>
#include <cstring>
#include <fstream>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace byteback {
namespace aff4 {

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
void wrLe16(uint8_t* p, uint16_t v) { p[0] = v & 0xFF; p[1] = (v >> 8) & 0xFF; }
void wrLe32(uint8_t* p, uint32_t v) {
    p[0] = v & 0xFF; p[1] = (v >> 8) & 0xFF;
    p[2] = (v >> 16) & 0xFF; p[3] = (v >> 24) & 0xFF;
}
void wrLe64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFF);
}

struct ZipEntry {
    std::string name;
    uint16_t method = 0;
    uint64_t compSize = 0;
    uint64_t uncompSize = 0;
    uint64_t localHdrOff = 0;
    uint64_t dataOff = 0;
};

bool parseZipCentralDir(std::ifstream& f, uint64_t fileSize, std::vector<ZipEntry>& out) {
    out.clear();
    if (fileSize < 22) return false;
    const size_t tailLen = static_cast<size_t>(std::min<uint64_t>(fileSize, 65557ull));
    std::vector<uint8_t> tail(tailLen);
    f.seekg(static_cast<std::streamoff>(fileSize - tailLen), std::ios::beg);
    f.read(reinterpret_cast<char*>(tail.data()), static_cast<std::streamsize>(tailLen));
    if (static_cast<size_t>(f.gcount()) != tailLen) return false;

    size_t eocd = std::string::npos;
    for (size_t i = tailLen - 22; ; --i) {
        if (rdLe32(tail.data() + i) == 0x06054B50u) {
            eocd = i;
            break;
        }
        if (i == 0) break;
    }
    if (eocd == std::string::npos) return false;

    const uint16_t entries = rdLe16(tail.data() + eocd + 10);
    const uint32_t cdSize = rdLe32(tail.data() + eocd + 12);
    const uint32_t cdOff = rdLe32(tail.data() + eocd + 16);
    if (cdOff >= fileSize || cdSize > fileSize - cdOff) return false;

    std::vector<uint8_t> cd(cdSize);
    f.seekg(static_cast<std::streamoff>(cdOff), std::ios::beg);
    f.read(reinterpret_cast<char*>(cd.data()), static_cast<std::streamsize>(cdSize));
    if (static_cast<size_t>(f.gcount()) != cdSize) return false;

    size_t pos = 0;
    for (uint16_t i = 0; i < entries && pos + 46 <= cdSize; ++i) {
        if (rdLe32(cd.data() + pos) != 0x02014B50u) break;
        const uint16_t method = rdLe16(cd.data() + pos + 10);
        const uint32_t csz = rdLe32(cd.data() + pos + 20);
        const uint32_t usz = rdLe32(cd.data() + pos + 24);
        const uint16_t nlen = rdLe16(cd.data() + pos + 28);
        const uint16_t xlen = rdLe16(cd.data() + pos + 30);
        const uint16_t clen = rdLe16(cd.data() + pos + 32);
        const uint32_t lhoff = rdLe32(cd.data() + pos + 42);
        if (pos + 46u + nlen + xlen + clen > cdSize) break;

        ZipEntry ze;
        ze.name.assign(reinterpret_cast<const char*>(cd.data() + pos + 46), nlen);
        ze.method = method;
        ze.compSize = csz;
        ze.uncompSize = usz;
        ze.localHdrOff = lhoff;
        // Read local header to compute exact data offset
        if (lhoff + 30 <= fileSize) {
            uint8_t lh[30]{};
            f.seekg(static_cast<std::streamoff>(lhoff), std::ios::beg);
            f.read(reinterpret_cast<char*>(lh), 30);
            if (f.gcount() == 30 && rdLe32(lh) == 0x04034B50u) {
                ze.dataOff = lhoff + 30ull + rdLe16(lh + 26) + rdLe16(lh + 28);
                out.push_back(std::move(ze));
            }
        }
        pos += 46u + nlen + xlen + clen;
    }
    return !out.empty();
}

bool readZipEntryBytes(std::ifstream& f, const ZipEntry& ze, std::vector<uint8_t>& out) {
    if (ze.compSize > (64ull << 20) || ze.uncompSize > (64ull << 20)) return false;
    std::vector<uint8_t> comp(static_cast<size_t>(ze.compSize));
    f.seekg(static_cast<std::streamoff>(ze.dataOff), std::ios::beg);
    f.read(reinterpret_cast<char*>(comp.data()), static_cast<std::streamsize>(comp.size()));
    if (static_cast<size_t>(f.gcount()) != comp.size()) return false;
    if (ze.method == 0) {
        out = std::move(comp);
        return true;
    }
    if (ze.method == 8) {
        out.resize(static_cast<size_t>(ze.uncompSize));
        z_stream zs{};
        if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) return false;
        zs.next_in = comp.data();
        zs.avail_in = static_cast<uInt>(comp.size());
        zs.next_out = out.data();
        zs.avail_out = static_cast<uInt>(out.size());
        const int rc = inflate(&zs, Z_FINISH);
        inflateEnd(&zs);
        return (rc == Z_STREAM_END || rc == Z_OK);
    }
    return false;
}

uint64_t parseTurtleU64(const std::string& turtle, const char* pred) {
    const size_t p = turtle.find(pred);
    if (p == std::string::npos) return 0;
    size_t i = p + std::strlen(pred);
    while (i < turtle.size() && (turtle[i] == ' ' || turtle[i] == '\t' || turtle[i] == '"')) ++i;
    uint64_t val = 0;
    while (i < turtle.size() && turtle[i] >= '0' && turtle[i] <= '9') {
        val = val * 10ull + static_cast<uint64_t>(turtle[i] - '0');
        ++i;
    }
    return val;
}

enum class Aff4Compression { Stored, Deflate, Lz4 };

struct BevyChunk {
    uint64_t offsetInBevy = 0;
    uint32_t length = 0;
};

class Aff4ByteSource final : public ByteSource {
public:
    Aff4ByteSource(std::string path, uint64_t logicalSize, uint32_t chunkSize,
                   Aff4Compression comp, uint64_t bevyDataOff, std::vector<BevyChunk> index)
        : path_(std::move(path)), logicalSize_(logicalSize), chunkSize_(chunkSize),
          comp_(comp), bevyDataOff_(bevyDataOff), index_(std::move(index)) {
        file_.open(utf8Path(path_), std::ios::binary);
    }

    uint64_t size() const override { return logicalSize_; }

    bool read(uint64_t offset, uint8_t* buf, size_t len) override {
        if (!buf) return false;
        if (len == 0) return true;
        if (offset >= logicalSize_ || len > logicalSize_ - offset) return false;

        std::lock_guard<std::mutex> lock(mu_);
        if (!file_.is_open()) return false;
        size_t done = 0;
        std::vector<uint8_t> chunkPlain;
        while (done < len) {
            const uint64_t cur = offset + done;
            const uint64_t cIdx = cur / chunkSize_;
            const size_t inChunk = static_cast<size_t>(cur % chunkSize_);
            const size_t validChunk = static_cast<size_t>(
                std::min<uint64_t>(chunkSize_, logicalSize_ - cIdx * chunkSize_));
            const size_t take = std::min<size_t>(len - done, validChunk - inChunk);
            if (!decodeChunkLocked(static_cast<size_t>(cIdx), validChunk, chunkPlain)) return false;
            std::memcpy(buf + done, chunkPlain.data() + inChunk, take);
            done += take;
        }
        return true;
    }

private:
    bool decodeChunkLocked(size_t idx, size_t expectedLen, std::vector<uint8_t>& out) {
        if (idx >= index_.size()) {
            out.assign(expectedLen, 0);
            return true;
        }
        const auto& c = index_[idx];
        if (c.length == 0) {
            out.assign(expectedLen, 0);
            return true;
        }
        std::vector<uint8_t> raw(c.length);
        file_.clear();
        file_.seekg(static_cast<std::streamoff>(bevyDataOff_ + c.offsetInBevy), std::ios::beg);
        file_.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(raw.size()));
        if (static_cast<size_t>(file_.gcount()) != raw.size()) return false;

        // Per AFF4 spec: if stored length == chunkSize, chunk is stored uncompressed!
        if (comp_ == Aff4Compression::Stored || raw.size() == expectedLen) {
            out = std::move(raw);
            return true;
        }
        if (comp_ == Aff4Compression::Deflate) {
            out.resize(expectedLen);
            uLongf dstLen = static_cast<uLongf>(expectedLen);
            if (::uncompress(out.data(), &dstLen, raw.data(), static_cast<uLong>(raw.size())) == Z_OK) {
                return true;
            }
            // Raw deflate fallback
            z_stream zs{};
            if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) return false;
            zs.next_in = raw.data();
            zs.avail_in = static_cast<uInt>(raw.size());
            zs.next_out = out.data();
            zs.avail_out = static_cast<uInt>(out.size());
            const int rc = inflate(&zs, Z_FINISH);
            inflateEnd(&zs);
            return (rc == Z_STREAM_END || rc == Z_OK);
        }
        if (comp_ == Aff4Compression::Lz4) {
            out.resize(expectedLen);
            const int got = LZ4_decompress_safe(reinterpret_cast<const char*>(raw.data()),
                                                reinterpret_cast<char*>(out.data()),
                                                static_cast<int>(raw.size()),
                                                static_cast<int>(expectedLen));
            return got >= 0;
        }
        return false;
    }

    std::string path_;
    uint64_t logicalSize_ = 0;
    uint32_t chunkSize_ = 32768u;
    Aff4Compression comp_ = Aff4Compression::Deflate;
    uint64_t bevyDataOff_ = 0;
    std::vector<BevyChunk> index_;
    std::mutex mu_;
    std::ifstream file_;
};

// Minimal ZIP Stored writer helper for AFF4 emission
struct OutZipItem {
    std::string name;
    std::vector<uint8_t> data;
    uint32_t crc32 = 0;
    uint64_t localOff = 0;
};

bool writeStoredZip(const std::string& destPath, std::vector<OutZipItem>& items, std::string& errOut) {
    std::ofstream f(utf8Path(destPath), std::ios::binary | std::ios::out | std::ios::trunc);
    if (!f.is_open()) {
        errOut = "cannot create AFF4 output file";
        return false;
    }
    uint64_t cursor = 0;
    for (auto& it : items) {
        it.localOff = cursor;
        it.crc32 = static_cast<uint32_t>(::crc32(0L, it.data.data(), static_cast<uInt>(it.data.size())));
        uint8_t lh[30]{};
        wrLe32(lh + 0, 0x04034B50u);
        wrLe16(lh + 4, 20u);
        wrLe16(lh + 8, 0u); // Stored
        wrLe32(lh + 14, it.crc32);
        wrLe32(lh + 18, static_cast<uint32_t>(it.data.size()));
        wrLe32(lh + 22, static_cast<uint32_t>(it.data.size()));
        wrLe16(lh + 26, static_cast<uint16_t>(it.name.size()));
        f.write(reinterpret_cast<const char*>(lh), 30);
        f.write(it.name.data(), static_cast<std::streamsize>(it.name.size()));
        f.write(reinterpret_cast<const char*>(it.data.data()), static_cast<std::streamsize>(it.data.size()));
        cursor += 30ull + it.name.size() + it.data.size();
    }
    const uint64_t cdStart = cursor;
    for (const auto& it : items) {
        uint8_t ch[46]{};
        wrLe32(ch + 0, 0x02014B50u);
        wrLe16(ch + 4, 20u);
        wrLe16(ch + 6, 20u);
        wrLe16(ch + 10, 0u);
        wrLe32(ch + 16, it.crc32);
        wrLe32(ch + 20, static_cast<uint32_t>(it.data.size()));
        wrLe32(ch + 24, static_cast<uint32_t>(it.data.size()));
        wrLe16(ch + 28, static_cast<uint16_t>(it.name.size()));
        wrLe32(ch + 42, static_cast<uint32_t>(it.localOff));
        f.write(reinterpret_cast<const char*>(ch), 46);
        f.write(it.name.data(), static_cast<std::streamsize>(it.name.size()));
        cursor += 46ull + it.name.size();
    }
    const uint64_t cdSize = cursor - cdStart;
    uint8_t eocd[22]{};
    wrLe32(eocd + 0, 0x06054B50u);
    wrLe16(eocd + 8, static_cast<uint16_t>(items.size()));
    wrLe16(eocd + 10, static_cast<uint16_t>(items.size()));
    wrLe32(eocd + 12, static_cast<uint32_t>(cdSize));
    wrLe32(eocd + 16, static_cast<uint32_t>(cdStart));
    f.write(reinterpret_cast<const char*>(eocd), 22);
    f.flush();
    if (!f.good()) {
        errOut = "failed writing AFF4 ZIP archive";
        return false;
    }
    return true;
}

} // namespace

bool isAff4File(const std::string& path) {
    std::ifstream f(utf8Path(path), std::ios::binary | std::ios::ate);
    if (!f.is_open()) return false;
    const uint64_t sz = static_cast<uint64_t>(f.tellg());
    std::vector<ZipEntry> entries;
    if (!parseZipCentralDir(f, sz, entries)) return false;
    for (const auto& ze : entries) {
        if (ze.name == "information.turtle") return true;
    }
    return false;
}

std::unique_ptr<ByteSource> openAff4ByteSource(const std::string& path, std::string& errOut) {
    std::ifstream f(utf8Path(path), std::ios::binary | std::ios::ate);
    if (!f.is_open()) {
        errOut = "cannot open AFF4 file";
        return nullptr;
    }
    const uint64_t sz = static_cast<uint64_t>(f.tellg());
    std::vector<ZipEntry> entries;
    if (!parseZipCentralDir(f, sz, entries)) {
        errOut = "invalid ZIP central directory in AFF4 file";
        return nullptr;
    }
    const ZipEntry* turtleEntry = nullptr;
    const ZipEntry* indexEntry = nullptr;
    const ZipEntry* bevyEntry = nullptr;
    for (const auto& ze : entries) {
        if (ze.name == "information.turtle") turtleEntry = &ze;
        else if (ze.name.size() > 6 && ze.name.compare(ze.name.size() - 6, 6, ".index") == 0) indexEntry = &ze;
    }
    if (!turtleEntry || !indexEntry) {
        errOut = "AFF4 container missing information.turtle or bevy .index";
        return nullptr;
    }
    const std::string bevyName = indexEntry->name.substr(0, indexEntry->name.size() - 6);
    for (const auto& ze : entries) {
        if (ze.name == bevyName && ze.method == 0) {
            bevyEntry = &ze;
            break;
        }
    }
    if (!bevyEntry) {
        errOut = "AFF4 container missing stored bevy data segment";
        return nullptr;
    }

    std::vector<uint8_t> turtleBytes, indexBytes;
    if (!readZipEntryBytes(f, *turtleEntry, turtleBytes) ||
        !readZipEntryBytes(f, *indexEntry, indexBytes)) {
        errOut = "failed reading AFF4 metadata or bevy index";
        return nullptr;
    }
    const std::string turtle(reinterpret_cast<const char*>(turtleBytes.data()), turtleBytes.size());
    uint64_t logicalSize = parseTurtleU64(turtle, "aff4:size");
    uint32_t chunkSize = static_cast<uint32_t>(parseTurtleU64(turtle, "aff4:chunkSize"));
    if (chunkSize == 0 || chunkSize > (4u << 20)) chunkSize = 32768u;
    Aff4Compression comp = Aff4Compression::Deflate;
    if (turtle.find("compression/stored") != std::string::npos) comp = Aff4Compression::Stored;
    else if (turtle.find("compression/lz4") != std::string::npos) comp = Aff4Compression::Lz4;

    if ((indexBytes.size() % 12) != 0 || indexBytes.empty()) {
        errOut = "AFF4 bevy.index size invalid";
        return nullptr;
    }
    const size_t nChunks = indexBytes.size() / 12;
    std::vector<BevyChunk> chunks;
    chunks.reserve(nChunks);
    for (size_t i = 0; i < nChunks; ++i) {
        const uint64_t off = rdLe64(indexBytes.data() + i * 12);
        const uint32_t len = rdLe32(indexBytes.data() + i * 12 + 8);
        if (off > bevyEntry->compSize || len > bevyEntry->compSize - off) {
            errOut = "AFF4 bevy.index chunk out of bounds";
            return nullptr;
        }
        chunks.push_back({off, len});
    }
    if (logicalSize == 0) logicalSize = static_cast<uint64_t>(nChunks) * chunkSize;
    return std::make_unique<Aff4ByteSource>(path, logicalSize, chunkSize, comp,
                                            bevyEntry->dataOff, std::move(chunks));
}

bool writeAff4ImageFromBuffer(const uint8_t* data, uint64_t size,
                              const std::string& destPath,
                              const std::string& caseName,
                              std::string& errOut,
                              uint32_t chunkSize) {
    if (!data || size == 0 || destPath.empty()) {
        errOut = "invalid AFF4 writer arguments";
        return false;
    }
    if (chunkSize == 0 || chunkSize > (1u << 20)) chunkSize = 32768u;

    std::vector<uint8_t> bevy;
    std::vector<uint8_t> index;
    const uint64_t numChunks = (size + chunkSize - 1) / chunkSize;
    index.reserve(static_cast<size_t>(numChunks * 12));

    for (uint64_t i = 0; i < numChunks; ++i) {
        const uint64_t off = i * chunkSize;
        const size_t clen = static_cast<size_t>(std::min<uint64_t>(chunkSize, size - off));
        uLongf compCap = ::compressBound(static_cast<uLong>(clen));
        std::vector<uint8_t> comp(static_cast<size_t>(compCap));
        const uint64_t bevyOff = bevy.size();
        uint32_t storedLen = static_cast<uint32_t>(clen);
        if (::compress2(comp.data(), &compCap, data + off, static_cast<uLong>(clen), Z_DEFAULT_COMPRESSION) == Z_OK &&
            compCap < clen) {
            bevy.insert(bevy.end(), comp.data(), comp.data() + compCap);
            storedLen = static_cast<uint32_t>(compCap);
        } else {
            bevy.insert(bevy.end(), data + off, data + off + clen);
        }
        uint8_t rec[12]{};
        wrLe64(rec + 0, bevyOff);
        wrLe32(rec + 8, storedLen);
        index.insert(index.end(), rec, rec + 12);
    }

    const std::string streamUrn = "aff4://byteback-image-0001";
    const std::string turtle =
        "@prefix aff4: <http://aff4.org/Schema#> .\n"
        "@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n\n"
        "<" + streamUrn + ">\n"
        "  a aff4:ImageStream ;\n"
        "  aff4:size " + std::to_string(size) + " ;\n"
        "  aff4:chunkSize " + std::to_string(chunkSize) + " ;\n"
        "  aff4:chunksPerSegment " + std::to_string(numChunks) + " ;\n"
        "  aff4:compressionMethod <https://www.ietf.org/rfc/rfc1950.txt> ;\n"
        "  aff4:caseName \"" + caseName + "\" .\n";

    std::vector<OutZipItem> items;
    items.push_back({"information.turtle", std::vector<uint8_t>(turtle.begin(), turtle.end()), 0, 0});
    items.push_back({"aff4%3A%2F%2Fbyteback-image-0001/00000000", std::move(bevy), 0, 0});
    items.push_back({"aff4%3A%2F%2Fbyteback-image-0001/00000000.index", std::move(index), 0, 0});
    return writeStoredZip(destPath, items, errOut);
}

bool writeAff4ImageFromReader(DiskReader& reader,
                              const std::string& destPath,
                              const std::string& caseName,
                              std::string& errOut,
                              uint32_t chunkSize) {
    const uint64_t sz = reader.getDiskSize();
    if (sz == 0 || sz > (256ull << 20)) {
        errOut = "AFF4 single-bevy writer currently supports sources up to 256 MiB";
        return false;
    }
    std::vector<uint8_t> buf(static_cast<size_t>(sz), 0);
    const auto rr = reader.readBytes(0, static_cast<uint32_t>(sz), buf.data());
    if (!rr.success) {
        errOut = "failed reading source for AFF4 container";
        return false;
    }
    return writeAff4ImageFromBuffer(buf.data(), buf.size(), destPath, caseName, errOut, chunkSize);
}

} // namespace aff4
} // namespace byteback
