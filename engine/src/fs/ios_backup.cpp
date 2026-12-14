#include "fs/ios_backup.h"
#include "recovery/path_util.h"
#include "../../third_party/sqlite3.h"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <map>
#include <sstream>

namespace byteback {
namespace {

constexpr uint32_t kIsoSector = 2048u;

void putBoth16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<uint8_t>(v & 0xFFu);
}

void putBoth32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[4] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    p[5] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[6] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[7] = static_cast<uint8_t>(v & 0xFFu);
}

void putIsoDate7(uint8_t* p, int64_t unixSec) {
    if (unixSec <= 0) {
        p[0] = 120; p[1] = 1; p[2] = 1; p[3] = 0; p[4] = 0; p[5] = 0; p[6] = 0;
        return;
    }
    std::time_t t = static_cast<std::time_t>(unixSec);
    std::tm tmv{};
#ifdef _WIN32
    gmtime_s(&tmv, &t);
#else
    gmtime_r(&t, &tmv);
#endif
    p[0] = static_cast<uint8_t>(std::max(0, std::min(255, tmv.tm_year)));
    p[1] = static_cast<uint8_t>(tmv.tm_mon + 1);
    p[2] = static_cast<uint8_t>(tmv.tm_mday);
    p[3] = static_cast<uint8_t>(tmv.tm_hour);
    p[4] = static_cast<uint8_t>(tmv.tm_min);
    p[5] = static_cast<uint8_t>(tmv.tm_sec);
    p[6] = 0; // UTC
}

std::vector<uint8_t> utf8ToUtf16Be(const std::string& s, size_t maxUnits) {
    std::vector<uint8_t> out;
    size_t i = 0;
    size_t units = 0;
    while (i < s.size() && units < maxUnits) {
        uint32_t cp = 0;
        const uint8_t b0 = static_cast<uint8_t>(s[i]);
        if (b0 < 0x80u) {
            cp = b0;
            i += 1;
        } else if ((b0 & 0xE0u) == 0xC0u && i + 1 < s.size()) {
            cp = ((b0 & 0x1Fu) << 6) | (static_cast<uint8_t>(s[i + 1]) & 0x3Fu);
            i += 2;
        } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < s.size()) {
            cp = ((b0 & 0x0Fu) << 12) |
                 ((static_cast<uint8_t>(s[i + 1]) & 0x3Fu) << 6) |
                 (static_cast<uint8_t>(s[i + 2]) & 0x3Fu);
            i += 3;
        } else if ((b0 & 0xF8u) == 0xF0u && i + 3 < s.size()) {
            cp = ((b0 & 0x07u) << 18) |
                 ((static_cast<uint8_t>(s[i + 1]) & 0x3Fu) << 12) |
                 ((static_cast<uint8_t>(s[i + 2]) & 0x3Fu) << 6) |
                 (static_cast<uint8_t>(s[i + 3]) & 0x3Fu);
            i += 4;
        } else {
            cp = '?';
            i += 1;
        }
        if (cp > 0xFFFFu) cp = '_'; // Joliet UCS-2 BMP
        out.push_back(static_cast<uint8_t>((cp >> 8) & 0xFFu));
        out.push_back(static_cast<uint8_t>(cp & 0xFFu));
        ++units;
    }
    return out;
}

struct DirNode {
    std::string name;
    std::map<std::string, std::unique_ptr<DirNode>> dirs;
    struct FileRef {
        std::string name;
        size_t entryIdx = 0;
        uint32_t startLba = 0;
        uint32_t sizeBytes = 0;
        int64_t mtime = 0;
    };
    std::vector<FileRef> files;
    uint32_t lba = 0;
    uint32_t byteSize = 0;
    std::vector<uint8_t> serialized;
};

void appendDirRecord(std::vector<uint8_t>& buf, uint32_t extentLba, uint32_t dataLen,
                     int64_t mtime, uint8_t flags, const std::vector<uint8_t>& fileId) {
    const uint8_t idLen = static_cast<uint8_t>(std::min<size_t>(fileId.size(), 210u));
    uint8_t recLen = static_cast<uint8_t>(33u + idLen + ((idLen % 2u == 0) ? 1u : 0u));
    // ECMA-119: a directory record may never cross a 2048-byte sector boundary.
    const size_t posInSec = buf.size() % kIsoSector;
    if (posInSec + recLen > kIsoSector) {
        buf.resize(buf.size() + (kIsoSector - posInSec), 0);
    }
    const size_t start = buf.size();
    buf.resize(start + recLen, 0);
    uint8_t* r = buf.data() + start;
    r[0] = recLen;
    r[1] = 0;
    putBoth32(r + 2, extentLba);
    putBoth32(r + 10, dataLen);
    putIsoDate7(r + 18, mtime);
    r[25] = flags;
    r[26] = 0;
    r[27] = 0;
    putBoth16(r + 28, 1u); // volume sequence number
    r[32] = idLen;
    if (idLen > 0) std::memcpy(r + 33, fileId.data(), idLen);
}

void collectDirsPreorder(DirNode* node, std::vector<DirNode*>& out) {
    out.push_back(node);
    for (auto& kv : node->dirs) {
        collectDirsPreorder(kv.second.get(), out);
    }
}

uint32_t serializeDirPlaceholder(DirNode* node, uint32_t selfLba, uint32_t parentLba,
                                 const std::map<const DirNode*, uint32_t>& dirLbas,
                                 const std::map<const DirNode*, uint32_t>& dirSizes) {
    std::vector<uint8_t> buf;
    appendDirRecord(buf, selfLba, dirSizes.count(node) ? dirSizes.at(node) : kIsoSector, 0, 0x02u, {0x00u});
    appendDirRecord(buf, parentLba, kIsoSector, 0, 0x02u, {0x01u});
    for (const auto& kv : node->dirs) {
        const DirNode* child = kv.second.get();
        const uint32_t cLba = dirLbas.count(child) ? dirLbas.at(child) : 0u;
        const uint32_t cSz = dirSizes.count(child) ? dirSizes.at(child) : kIsoSector;
        appendDirRecord(buf, cLba, cSz, 0, 0x02u, utf8ToUtf16Be(child->name, 64));
    }
    for (const auto& f : node->files) {
        appendDirRecord(buf, f.startLba, f.sizeBytes, f.mtime, 0x00u, utf8ToUtf16Be(f.name, 64));
    }
    if (buf.size() % kIsoSector != 0) {
        buf.resize(((buf.size() + kIsoSector - 1) / kIsoSector) * kIsoSector, 0);
    }
    if (buf.empty()) buf.resize(kIsoSector, 0);
    node->serialized = std::move(buf);
    return static_cast<uint32_t>(node->serialized.size());
}

struct BackingExtent {
    uint64_t isoOffset = 0;
    uint64_t byteLength = 0;
    std::string hostPath;
};

class LogicalIsoVolume final : public VirtualVolume {
public:
    LogicalIsoVolume(std::vector<uint8_t> meta, std::vector<BackingExtent> extents,
                     uint64_t totalCapacity, std::string key)
        : meta_(std::move(meta)), extents_(std::move(extents)),
          capacity_(totalCapacity), key_(std::move(key)) {}

    std::vector<uint8_t> read(size_t offset, size_t len) const override {
        if (len == 0 || offset >= capacity_) return {};
        const size_t avail = static_cast<size_t>(std::min<uint64_t>(len, capacity_ - offset));
        std::vector<uint8_t> out(avail, 0);
        size_t pos = 0;
        while (pos < avail) {
            const uint64_t cur = static_cast<uint64_t>(offset) + pos;
            if (cur < meta_.size()) {
                const size_t take = static_cast<size_t>(std::min<uint64_t>(avail - pos, meta_.size() - cur));
                std::memcpy(out.data() + pos, meta_.data() + cur, take);
                pos += take;
                continue;
            }
            // Binary search the extent whose isoOffset <= cur.
            auto it = std::upper_bound(
                extents_.begin(), extents_.end(), cur,
                [](uint64_t v, const BackingExtent& e) { return v < e.isoOffset; });
            if (it == extents_.begin()) {
                const uint64_t gap = (it != extents_.end()) ? (it->isoOffset - cur) : (avail - pos);
                pos += static_cast<size_t>(std::min<uint64_t>(avail - pos, gap));
                continue;
            }
            --it;
            const uint64_t rel = cur - it->isoOffset;
            if (rel >= it->byteLength) {
                // Inside trailing 2048-byte sector padding (zeros already filled).
                auto nextIt = it + 1;
                const uint64_t nextStart = (nextIt != extents_.end()) ? nextIt->isoOffset : capacity_;
                const uint64_t skip = (nextStart > cur) ? (nextStart - cur) : (avail - pos);
                pos += static_cast<size_t>(std::min<uint64_t>(avail - pos, skip));
                continue;
            }
            const size_t take = static_cast<size_t>(std::min<uint64_t>(avail - pos, it->byteLength - rel));
            std::ifstream f(utf8Path(it->hostPath), std::ios::binary);
            if (f.is_open()) {
                f.seekg(static_cast<std::streamoff>(rel), std::ios::beg);
                f.read(reinterpret_cast<char*>(out.data() + pos), static_cast<std::streamsize>(take));
            }
            pos += take;
        }
        return out;
    }

    uint64_t capacity() const override { return capacity_; }
    std::string resumeKey() const override { return key_; }

private:
    std::vector<uint8_t> meta_;
    std::vector<BackingExtent> extents_;
    uint64_t capacity_ = 0;
    std::string key_;
};

std::string extractPlistString(const std::string& xml, const std::string& key) {
    const std::string needle = "<key>" + key + "</key>";
    size_t p = xml.find(needle);
    if (p == std::string::npos) return {};
    size_t s = xml.find("<string>", p + needle.size());
    if (s == std::string::npos) return {};
    s += 8;
    size_t e = xml.find("</string>", s);
    if (e == std::string::npos) return {};
    return xml.substr(s, e - s);
}

bool extractPlistBool(const std::string& xml, const std::string& key) {
    const std::string needle = "<key>" + key + "</key>";
    size_t p = xml.find(needle);
    if (p == std::string::npos) return false;
    size_t nextKey = xml.find("<key>", p + needle.size());
    size_t tPos = xml.find("<true/>", p + needle.size());
    return tPos != std::string::npos && (nextKey == std::string::npos || tPos < nextKey);
}

std::string readTextFileHead(const std::filesystem::path& p, size_t maxBytes = 256 * 1024) {
    std::ifstream f(p, std::ios::binary);
    if (!f.is_open()) return {};
    std::string s(maxBytes, '\0');
    f.read(s.data(), static_cast<std::streamsize>(maxBytes));
    s.resize(static_cast<size_t>(f.gcount()));
    return s;
}

int64_t fileMtimeUnix(const std::filesystem::path& p) {
    std::error_code ec;
    const auto ft = std::filesystem::last_write_time(p, ec);
    if (ec) return 0;
    const auto sysNow = std::chrono::system_clock::now();
    const auto fileNow = std::filesystem::file_time_type::clock::now();
    const auto sysTp = std::chrono::time_point_cast<std::chrono::system_clock::duration>(ft - fileNow + sysNow);
    return std::chrono::duration_cast<std::chrono::seconds>(sysTp.time_since_epoch()).count();
}

} // namespace

std::shared_ptr<VirtualVolume> buildLogicalIsoVolume(
    const std::string& volumeLabel,
    const std::string& resumeKey,
    std::vector<LogicalFileEntry> entries,
    std::string& errOut) {
    if (entries.empty()) {
        errOut = "no files found in logical backup source";
        return nullptr;
    }

    auto root = std::make_unique<DirNode>();
    root->name = "";

    // Build nested directory tree from virtual paths.
    for (size_t idx = 0; idx < entries.size(); ++idx) {
        std::string vp = entries[idx].virtualPath;
        for (char& c : vp) if (c == '\\') c = '/';
        while (!vp.empty() && vp.front() == '/') vp.erase(vp.begin());
        if (vp.empty()) continue;

        DirNode* cur = root.get();
        size_t pos = 0;
        while (true) {
            const size_t sl = vp.find('/', pos);
            if (sl == std::string::npos) {
                std::string fname = vp.substr(pos);
                if (!fname.empty()) {
                    DirNode::FileRef ref;
                    ref.name = std::move(fname);
                    ref.entryIdx = idx;
                    ref.sizeBytes = static_cast<uint32_t>(std::min<uint64_t>(entries[idx].sizeBytes, 0xFFFFFF00ull));
                    ref.mtime = entries[idx].modifiedAt;
                    cur->files.push_back(std::move(ref));
                }
                break;
            }
            std::string seg = vp.substr(pos, sl - pos);
            pos = sl + 1;
            if (seg.empty() || seg == "." || seg == "..") continue;
            auto& child = cur->dirs[seg];
            if (!child) {
                child = std::make_unique<DirNode>();
                child->name = seg;
            }
            cur = child.get();
        }
    }

    std::vector<DirNode*> allDirs;
    collectDirsPreorder(root.get(), allDirs);

    // Pass 1: measure directory byte sizes to compute exact LBAs.
    // Sectors 0..15: system area, 16: PVD, 17: Joliet SVD, 18: VDT, 19+: directories, then file extents.
    std::map<const DirNode*, uint32_t> dirLbas;
    std::map<const DirNode*, uint32_t> dirSizes;
    uint32_t nextLba = 19u;
    for (DirNode* d : allDirs) {
        const uint32_t sz = serializeDirPlaceholder(d, 0, 0, dirLbas, dirSizes);
        dirLbas[d] = nextLba;
        dirSizes[d] = sz;
        d->lba = nextLba;
        d->byteSize = sz;
        nextLba += (sz + kIsoSector - 1) / kIsoSector;
    }

    // Assign file extent LBAs sequentially after all directory sectors.
    std::vector<BackingExtent> extents;
    extents.reserve(entries.size());
    for (DirNode* d : allDirs) {
        for (auto& f : d->files) {
            if (f.sizeBytes == 0) {
                f.startLba = nextLba;
                continue;
            }
            f.startLba = nextLba;
            BackingExtent ex;
            ex.isoOffset = static_cast<uint64_t>(nextLba) * kIsoSector;
            ex.byteLength = f.sizeBytes;
            ex.hostPath = entries[f.entryIdx].hostPath;
            extents.push_back(std::move(ex));
            nextLba += (f.sizeBytes + kIsoSector - 1) / kIsoSector;
        }
    }

    // Pass 2: finalize directory blocks with real LBAs & sizes.
    std::map<const DirNode*, uint32_t> parentLbaMap;
    parentLbaMap[root.get()] = root->lba;
    for (DirNode* d : allDirs) {
        for (const auto& kv : d->dirs) parentLbaMap[kv.second.get()] = d->lba;
    }
    const uint32_t metaSectors = allDirs.back()->lba + (allDirs.back()->byteSize / kIsoSector);
    std::vector<uint8_t> meta(static_cast<size_t>(metaSectors) * kIsoSector, 0);

    // Build PVD at sector 16 and Joliet SVD at sector 17, VDT at sector 18.
    auto fillDescriptor = [&](uint8_t* desc, uint8_t type, bool joliet) {
        desc[0] = type;
        std::memcpy(desc + 1, "CD001", 5);
        desc[6] = 1;
        std::memset(desc + 8, ' ', 64);
        if (joliet) {
            const auto vbe = utf8ToUtf16Be(volumeLabel, 16);
            std::memset(desc + 40, 0, 32);
            if (!vbe.empty()) std::memcpy(desc + 40, vbe.data(), std::min<size_t>(vbe.size(), 32));
            // Joliet UCS-2 Level 3 escape sequence: %/E
            desc[88] = 0x25; desc[89] = 0x2F; desc[90] = 0x45;
        } else {
            const size_t n = std::min<size_t>(volumeLabel.size(), 32);
            std::memcpy(desc + 40, volumeLabel.data(), n);
        }
        putBoth32(desc + 80, nextLba);          // Volume Space Size
        putBoth16(desc + 120, 1u);              // Volume Set Size
        putBoth16(desc + 124, 1u);              // Volume Sequence Number
        putBoth16(desc + 128, static_cast<uint16_t>(kIsoSector)); // Logical Block Size
        // Root directory record at offset 156 (34 bytes).
        uint8_t* rr = desc + 156;
        rr[0] = 34;
        putBoth32(rr + 2, root->lba);
        putBoth32(rr + 10, root->byteSize);
        putIsoDate7(rr + 18, 0);
        rr[25] = 0x02u;
        putBoth16(rr + 28, 1u);
        rr[32] = 1;
        rr[33] = 0x00u;
        desc[881] = 1; // File Structure Version
    };
    fillDescriptor(meta.data() + 16u * kIsoSector, 1u, false);
    fillDescriptor(meta.data() + 17u * kIsoSector, 2u, true);
    uint8_t* vdt = meta.data() + 18u * kIsoSector;
    vdt[0] = 255u;
    std::memcpy(vdt + 1, "CD001", 5);
    vdt[6] = 1u;

    for (DirNode* d : allDirs) {
        serializeDirPlaceholder(d, d->lba, parentLbaMap[d], dirLbas, dirSizes);
        std::memcpy(meta.data() + static_cast<size_t>(d->lba) * kIsoSector,
                    d->serialized.data(), d->serialized.size());
    }

    const uint64_t totalCap = static_cast<uint64_t>(nextLba) * kIsoSector;
    return std::make_shared<LogicalIsoVolume>(std::move(meta), std::move(extents), totalCap, resumeKey);
}

std::vector<IosBackupInfo> discoverIosBackups(const std::vector<std::string>& extraRoots) {
    namespace fs = std::filesystem;
    std::vector<fs::path> roots;
    for (const auto& r : extraRoots) {
        if (!r.empty()) roots.push_back(utf8Path(r));
    }
#ifdef _WIN32
    if (const char* appData = std::getenv("APPDATA"); appData && appData[0] != '\0') {
        roots.push_back(utf8Path(appData) / "Apple Computer" / "MobileSync" / "Backup");
    }
    if (const char* userProf = std::getenv("USERPROFILE"); userProf && userProf[0] != '\0') {
        roots.push_back(utf8Path(userProf) / "Apple" / "MobileSync" / "Backup");
    }
#endif

    std::vector<IosBackupInfo> out;
    std::error_code ec;
    for (const auto& root : roots) {
        if (!fs::exists(root, ec) || !fs::is_directory(root, ec)) continue;
        for (const auto& entry : fs::directory_iterator(root, ec)) {
            if (ec || !entry.is_directory(ec)) continue;
            const fs::path dir = entry.path();
            const fs::path manifestDb = dir / "Manifest.db";
            if (!fs::exists(manifestDb, ec)) continue;

            IosBackupInfo info;
            info.backupDir = pathToUtf8(dir);
            info.id = "iosbackup:" + info.backupDir;

            const std::string infoXml = readTextFileHead(dir / "Info.plist");
            info.deviceName = extractPlistString(infoXml, "Device Name");
            info.productType = extractPlistString(infoXml, "Product Type");
            info.iosVersion = extractPlistString(infoXml, "Product Version");
            info.serialNumber = extractPlistString(infoXml, "Serial Number");
            if (info.deviceName.empty()) info.deviceName = pathToUtf8(dir.filename());

            const std::string manifestXml = readTextFileHead(dir / "Manifest.plist");
            info.encrypted = extractPlistBool(manifestXml, "IsEncrypted");

            sqlite3* db = nullptr;
            if (sqlite3_open_v2(pathToUtf8(manifestDb).c_str(), &db, SQLITE_OPEN_READONLY, nullptr) == SQLITE_OK) {
                sqlite3_stmt* st = nullptr;
                if (sqlite3_prepare_v2(db, "SELECT COUNT(*) FROM Files WHERE flags = 1;", -1, &st, nullptr) == SQLITE_OK) {
                    if (sqlite3_step(st) == SQLITE_ROW) {
                        info.fileCount = static_cast<uint64_t>(sqlite3_column_int64(st, 0));
                    }
                    sqlite3_finalize(st);
                }
                sqlite3_close(db);
            }
            // Sum host payload size (bounded to avoid stalling UI on giant backups)
            uint64_t bytes = 0;
            size_t walked = 0;
            for (const auto& sub : fs::recursive_directory_iterator(dir, fs::directory_options::skip_permission_denied, ec)) {
                if (ec) break;
                if (sub.is_regular_file(ec)) {
                    bytes += sub.file_size(ec);
                    if (++walked >= 200000) break;
                }
            }
            info.totalBytes = bytes;
            out.push_back(std::move(info));
        }
    }
    return out;
}

std::shared_ptr<VirtualVolume> assembleIosBackupVolume(const std::string& backupDir, std::string& errOut) {
    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::path dir = utf8Path(backupDir);
    if (!fs::exists(dir, ec) || !fs::is_directory(dir, ec)) {
        errOut = "iOS backup directory does not exist: " + backupDir;
        return nullptr;
    }
    const std::string manifestXml = readTextFileHead(dir / "Manifest.plist");
    if (extractPlistBool(manifestXml, "IsEncrypted")) {
        errOut = "iOS backup is encrypted; decrypt it in iTunes/Apple Devices before scanning";
        return nullptr;
    }
    const fs::path manifestDb = dir / "Manifest.db";
    if (!fs::exists(manifestDb, ec)) {
        errOut = "Manifest.db not found in iOS backup directory";
        return nullptr;
    }

    sqlite3* db = nullptr;
    if (sqlite3_open_v2(pathToUtf8(manifestDb).c_str(), &db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
        errOut = "cannot open iOS Manifest.db";
        if (db) sqlite3_close(db);
        return nullptr;
    }

    std::vector<LogicalFileEntry> entries;
    sqlite3_stmt* st = nullptr;
    if (sqlite3_prepare_v2(db, "SELECT fileID, domain, relativePath FROM Files WHERE flags = 1;", -1, &st, nullptr) == SQLITE_OK) {
        while (sqlite3_step(st) == SQLITE_ROW) {
            const char* fid = reinterpret_cast<const char*>(sqlite3_column_text(st, 0));
            const char* dom = reinterpret_cast<const char*>(sqlite3_column_text(st, 1));
            const char* rel = reinterpret_cast<const char*>(sqlite3_column_text(st, 2));
            if (!fid || fid[0] == '\0' || !rel || rel[0] == '\0') continue;
            const std::string fileId(fid);
            fs::path hostFile;
            if (fileId.size() >= 2) {
                hostFile = dir / fileId.substr(0, 2) / fileId;
            }
            if (!fs::exists(hostFile, ec)) {
                hostFile = dir / fileId;
            }
            if (!fs::exists(hostFile, ec) || !fs::is_regular_file(hostFile, ec)) continue;

            LogicalFileEntry e;
            const std::string domainStr = (dom && dom[0] != '\0') ? std::string(dom) : std::string("Root");
            e.virtualPath = domainStr + "/" + std::string(rel);
            e.hostPath = pathToUtf8(hostFile);
            e.sizeBytes = fs::file_size(hostFile, ec);
            e.modifiedAt = fileMtimeUnix(hostFile);
            entries.push_back(std::move(e));
        }
        sqlite3_finalize(st);
    }
    sqlite3_close(db);

    if (entries.empty()) {
        errOut = "no readable backup payload files found in Manifest.db";
        return nullptr;
    }
    return buildLogicalIsoVolume("IOS_BACKUP", "iosbackup:" + backupDir, std::move(entries), errOut);
}

std::shared_ptr<VirtualVolume> assembleLogicalFolderVolume(
    const std::string& folderDir, const std::string& volumeLabel, std::string& errOut) {
    namespace fs = std::filesystem;
    std::error_code ec;
    const fs::path root = utf8Path(folderDir);
    if (!fs::exists(root, ec) || !fs::is_directory(root, ec)) {
        errOut = "folder does not exist: " + folderDir;
        return nullptr;
    }
    std::vector<LogicalFileEntry> entries;
    for (const auto& item : fs::recursive_directory_iterator(root, fs::directory_options::skip_permission_denied, ec)) {
        if (ec) break;
        if (!item.is_regular_file(ec)) continue;
        const fs::path rel = fs::relative(item.path(), root, ec);
        if (ec) continue;
        LogicalFileEntry e;
        e.virtualPath = pathToUtf8(rel);
        e.hostPath = pathToUtf8(item.path());
        e.sizeBytes = item.file_size(ec);
        e.modifiedAt = fileMtimeUnix(item.path());
        entries.push_back(std::move(e));
        if (entries.size() >= 65000) break;
    }
    return buildLogicalIsoVolume(volumeLabel, "folder:" + folderDir, std::move(entries), errOut);
}

} // namespace byteback
