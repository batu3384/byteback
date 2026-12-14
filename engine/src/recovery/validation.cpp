#include "recovery/validation.h"
#include "recovery/path_util.h"
#include "scan/discovery_sources.h"
#include "fs/refs_integrity.h"
#include "carver/file_validators.h"
#include "carver/structural_parsers.h"
#include "recovery/media_repair.h"
#include "byteback_io.h"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <fstream>

namespace byteback {

namespace {

int dispatchValidator(const std::string& ext, const uint8_t* data, size_t size) {
    using namespace carver;
    if (ext == "jpg" || ext == "jpeg") return validateJpeg(data, size);
    if (ext == "png") return validatePng(data, size);
    if (ext == "zip" || ext == "docx" || ext == "xlsx" || ext == "pptx" ||
        ext == "odt" || ext == "ods" || ext == "odp" || ext == "epub" ||
        ext == "jar") return validateZip(data, size);
    if (ext == "pdf") return validatePdf(data, size);
    if (ext == "gz" || ext == "gzip" || ext == "tgz") return validateGzip(data, size);
    if (ext == "riff") return validateRiff(data, size);
    if (ext == "bmp") return validateBmp(data, size);
    if (ext == "ts") return validateMpegTs(data, size);
    if (ext == "sqlite") return validateSqlite(data, size);
    if (ext == "db") {
        // Non-SQLite .db files (e.g. Windows Thumbs.db OLE2, thumbcache_*.db) must not fail as corrupt SQLite.
        if (data && size >= 16 && std::memcmp(data, "SQLite format 3\0", 16) == 0) {
            return validateSqlite(data, size);
        }
        return -1;
    }
    if (ext == "mp4" || ext == "mov" || ext == "m4v" || ext == "m4a" ||
        ext == "qt" || ext == "3gp") return validateMp4(data, size);
    return -1; // no structural validator — do not fail on unknown types
}

bool isCarveSource(const std::string& source) {
    return source == "carver" || source == "carver_bgc";
}

bool isMetadataRecoverSource(const std::string& source) {
    if (source.empty() || isCarveSource(source)) return false;
    if (isDiscoverySourceName(source)) return false;
    return true;
}

bool hasStructuralValidator(const std::string& ext) {
    return ext == "jpg" || ext == "jpeg" || ext == "png" || ext == "zip" ||
           ext == "docx" || ext == "xlsx" || ext == "pptx" || ext == "odt" ||
           ext == "ods" || ext == "odp" || ext == "epub" || ext == "jar" ||
           ext == "pdf" || ext == "gz" || ext == "gzip" || ext == "tgz" ||
           ext == "riff" || ext == "bmp" || ext == "ts" || ext == "sqlite" ||
           ext == "db" || ext == "mp4" || ext == "mov" || ext == "m4v" ||
           ext == "m4a" || ext == "qt" || ext == "3gp";
}

bool needsTailSample(const std::string& ext) {
    return ext == "zip" || ext == "docx" || ext == "xlsx" || ext == "pptx" ||
           ext == "odt" || ext == "ods" || ext == "odp" || ext == "epub" ||
           ext == "jar" || ext == "pdf";
}

void checkSizeConsistency(RecoveryResult& result, const FileRecord& record) {
    if (record.sizeBytes == 0 || result.bytesRecovered == 0) return;
    if (result.bytesRecovered >= record.sizeBytes) return;

    const uint64_t pct = (result.bytesRecovered * 100) / record.sizeBytes;
    const std::string partial = "partial recovery: " + std::to_string(result.bytesRecovered) +
                                " / " + std::to_string(record.sizeBytes) + " bytes";
    if (result.validationError.empty()) result.validationError = partial;
    else result.validationError += "; " + partial;
    if (result.validationScore < 0 || static_cast<uint64_t>(result.validationScore) > pct) {
        result.validationScore = static_cast<int>(pct);
    }

    // Deleted metadata hits with truncated payload must not report success.
    if (record.status == 0 && isMetadataRecoverSource(record.source) && pct < 90) {
        result.success = false;
        if (result.error.empty()) result.error = partial;
    }
}

void validateRecoveredStructure(RecoveryResult& result, const FileRecord& record) {
    const std::string& path = result.repairedPath.empty() ? result.destPath : result.repairedPath;
    const std::string ext = extensionFromRecord(record);
    if (!hasStructuralValidator(ext)) {
        std::error_code ec;
        const auto sz = std::filesystem::file_size(utf8Path(path), ec);
        if (ec) {
            result.validationScore = 0;
            result.validationError = "could not reopen recovered file";
            return;
        }
        if (sz == 0 && record.sizeBytes > 0) {
            result.validationScore = 0;
            result.validationError = "empty recovered file";
            result.success = false;
        }
        return;
    }

    std::ifstream in(utf8Path(path), std::ios::binary);
    if (!in) {
        result.validationScore = 0;
        result.validationError = "could not reopen recovered file";
        return;
    }

    constexpr size_t kMax = 1 << 20;
    std::vector<uint8_t> buf(kMax);
    in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(kMax));
    size_t n = static_cast<size_t>(in.gcount());
    if (n == 0) {
        result.validationScore = 0;
        result.validationError = "empty recovered file";
        result.success = false;
        return;
    }

    // ZIP EOCD / PDF %%EOF live at the file end. First-1-MiB-only used to
    // fail intact archives larger than the head window.
    if (needsTailSample(ext)) {
        in.clear();
        in.seekg(0, std::ios::end);
        const std::streamoff endPos = in.tellg();
        if (endPos > static_cast<std::streamoff>(n)) {
            constexpr std::streamoff kTail = 64 * 1024;
            const std::streamoff tailOff = endPos > kTail ? endPos - kTail : 0;
            in.clear();
            if (in.seekg(tailOff)) {
                const size_t tailCap = static_cast<size_t>(endPos - tailOff);
                std::vector<uint8_t> tail(tailCap);
                in.read(reinterpret_cast<char*>(tail.data()), static_cast<std::streamsize>(tailCap));
                const size_t tn = static_cast<size_t>(in.gcount());
                buf.resize(n + tn);
                if (tn > 0) std::memcpy(buf.data() + n, tail.data(), tn);
                n += tn;
            }
        }
    }

    const int score = validateCarvedBuffer(ext, buf.data(), n);
    result.validationScore = score;
    if (score >= 0 && score < 60) {
        result.validationError = result.validationError.empty()
                                     ? "structure validation failed"
                                     : result.validationError + "; structure validation failed";
        result.success = false;
    }
}

} // namespace

std::string extensionFromRecord(const FileRecord& record) {
    if (!record.extension.empty()) {
        std::string ext = record.extension;
        if (!ext.empty() && ext[0] == '.') ext.erase(ext.begin());
        std::transform(ext.begin(), ext.end(), ext.begin(),
                       [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (!ext.empty()) return ext;
    }
    auto dot = record.name.find_last_of('.');
    if (dot == std::string::npos || dot + 1 >= record.name.size()) return {};
    std::string ext = record.name.substr(dot + 1);
    std::transform(ext.begin(), ext.end(), ext.begin(),
                   [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return ext;
}

int validateCarvedBuffer(const std::string& ext, const uint8_t* data, size_t size) {
    if (!data || size == 0) return 0;
    const int score = dispatchValidator(ext, data, size);
    return score < 0 ? 0 : score;
}

bool writeRepairedSidecar(RecoveryResult& result, const std::vector<uint8_t>& buf) {
    const auto dest = utf8Path(result.destPath);
    const std::string name = pathToUtf8(dest.stem()) + "_repaired" + pathToUtf8(dest.extension());
    const std::string path = uniqueDestPath(pathToUtf8(dest.parent_path()), name);
    if (path.empty()) return false;
    std::ofstream out(utf8Path(path), std::ios::binary | std::ios::trunc);
    if (!out) return false;
    out.write(reinterpret_cast<const char*>(buf.data()), static_cast<std::streamsize>(buf.size()));
    if (!out) return false;
    result.repairedPath = path;
    return true;
}

// Read the whole recovered file, run the phase-1C repair pass and, when the
// pass produced a repaired byte stream, write it as a _repaired sidecar.
// destPath always keeps the recovered bytes (forensic default).
void repairWith(RecoveryResult& result, const FileRecord& record,
                const char* extA, const char* extB,
                repair::RepairOutcome (*fn)(const uint8_t*, size_t)) {
    const std::string ext = extensionFromRecord(record);
    if (ext != extA && (!extB || ext != extB)) return;
    if (result.destPath.empty()) return;
    std::ifstream in(utf8Path(result.destPath), std::ios::binary | std::ios::ate);
    if (!in) return;
    const std::streamoff sz = in.tellg();
    // shortcut: 128 MiB cap keeps repair memory transient for one file;
    // larger media is left bit-exact even when the user opted in.
    if (sz <= 0 || sz > static_cast<std::streamoff>(128 << 20)) return;
    const size_t n = static_cast<size_t>(sz);
    in.seekg(0);
    std::vector<uint8_t> buf(n);
    in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(n));
    if (static_cast<size_t>(in.gcount()) != n) return;
    in.close();
    repair::RepairOutcome outcome = fn(buf.data(), buf.size());
    if (!outcome.repaired || outcome.data.empty()) return;
    writeRepairedSidecar(result, outcome.data);
}

void maybeRepairJpegOnDisk(RecoveryResult& result, const FileRecord& record) {
    repairWith(result, record, "jpg", "jpeg", &repair::repairJpeg);
}

void maybeRepairPngOnDisk(RecoveryResult& result, const FileRecord& record) {
    repairWith(result, record, "png", nullptr, &repair::repairPng);
}

void maybeRebuildPdfXrefOnDisk(RecoveryResult& result, const FileRecord& record) {
    if (extensionFromRecord(record) != "pdf") return;
    if (result.destPath.empty()) return;
    std::ifstream in(utf8Path(result.destPath), std::ios::binary | std::ios::ate);
    if (!in) return;
    const std::streamoff sz = in.tellg();
    if (sz <= 0 || sz > static_cast<std::streamoff>(16 << 20)) return;
    const size_t n = static_cast<size_t>(sz);
    in.seekg(0);
    std::vector<uint8_t> buf(n);
    in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(n));
    if (static_cast<size_t>(in.gcount()) != n) return;
    in.close();
    if (!carver::rebuildMissingPdfXref(buf)) return;
    writeRepairedSidecar(result, buf);
}

void maybeRebuildZipDirectoryOnDisk(RecoveryResult& result, const FileRecord& record) {
    const std::string ext = extensionFromRecord(record);
    if (ext != "zip" && ext != "docx" && ext != "xlsx" && ext != "pptx" &&
        ext != "odt" && ext != "ods" && ext != "odp" && ext != "epub" && ext != "jar") {
        return;
    }
    if (result.destPath.empty()) return;
    std::ifstream in(utf8Path(result.destPath), std::ios::binary | std::ios::ate);
    if (!in) return;
    const std::streamoff sz = in.tellg();
    if (sz <= 0 || sz > static_cast<std::streamoff>(16 << 20)) return;
    const size_t n = static_cast<size_t>(sz);
    in.seekg(0);
    std::vector<uint8_t> buf(n);
    in.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(n));
    if (static_cast<size_t>(in.gcount()) != n) return;
    in.close();
    if (!carver::rebuildMissingZipDirectory(buf)) return;
    writeRepairedSidecar(result, buf);
}

void applyPostRecoveryValidation(RecoveryResult& result, const FileRecord& record,
                                    bool repairEnabled) {
    if (!result.success || result.destPath.empty()) return;

    if (repairEnabled) {
        maybeRepairJpegOnDisk(result, record);
        maybeRepairPngOnDisk(result, record);
        maybeRebuildPdfXrefOnDisk(result, record);
        maybeRebuildZipDirectoryOnDisk(result, record);
    }

    checkSizeConsistency(result, record);

    if (record.source == "refs" && record.integrityChecksum != 0 && !record.residentData.empty()) {
        const uint64_t got = refsCrc64Ecma(record.residentData.data(), record.residentData.size());
        if (got != record.integrityChecksum) {
            result.validationScore = 15;
            result.validationError = "ReFS integrity checksum mismatch";
            result.success = false;
            return;
        }
        result.validationScore = 90;
        return;
    }

    if (isCarveSource(record.source) || isMetadataRecoverSource(record.source)) {
        validateRecoveredStructure(result, record);
    }
}

} // namespace byteback
