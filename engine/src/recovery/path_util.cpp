#include "recovery/path_util.h"
#include <filesystem>
#include <cctype>
#include <string>

namespace byteback {

namespace {

void sanitizeWindowsComponent(std::string& component) {
    for (char& c : component) {
        if (static_cast<unsigned char>(c) < 0x20 || c == '/' || c == '\\' || c == ':' ||
            c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|') {
            c = '_';
        }
    }
}

// Win32 reserves CON/PRN/AUX/NUL/COM1-9/LPT1-9 as device names — including
// names with an extension ("nul.bin" opens the NUL device), matched on the
// part before the first dot. true => must not be used as a file/dir name.
bool isReservedWindowsName(const std::string& name) {
    static const char* kReserved[] = {"CON",  "PRN",  "AUX",  "NUL",
                                      "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
                                      "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"};
    const size_t dot = name.find('.');
    const std::string stem = name.substr(0, dot);
    if (stem.empty()) return false;
    std::string upper;
    upper.reserve(stem.size());
    for (char c : stem) upper += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    for (const char* r : kReserved) {
        if (upper == r) return true;
    }
    return false;
}

} // namespace

std::filesystem::path utf8Path(const std::string& utf8) {
#ifdef _WIN32
    return std::filesystem::u8path(utf8);
#else
    return std::filesystem::path(utf8);
#endif
}

std::string pathToUtf8(const std::filesystem::path& p) {
#ifdef _WIN32
    return p.u8string();
#else
    return p.generic_string();
#endif
}

std::string safeBasename(const std::string& name) {
    // The paths byteback parses come from the SOURCE filesystem (NTFS/ReFS
    // use backslash separators) — std::filesystem on POSIX treats '\' as an
    // ordinary character, so "..\\..\\evil" would survive as one filename
    // component there. Normalise first: the recovered tree must have the
    // same shape on every host platform.
    std::string unified = name;
    for (char& c : unified) {
        if (c == '\\') c = '/';
    }
    std::string base = pathToUtf8(utf8Path(unified).filename());
    sanitizeWindowsComponent(base);
    // Win32 strips trailing dots/spaces on create — the recovered file would
    // silently get a different name than the record claims.
    while (!base.empty() && (base.back() == '.' || base.back() == ' ')) base.pop_back();
    if (base.empty() || base == "." || base == "..") return "recovered_file.bin";
    if (isReservedWindowsName(base)) {
        const size_t dot = base.find('.');
        base = base.substr(0, dot) + "_file" + (dot == std::string::npos ? "" : base.substr(dot));
    }
    return base;
}

// Sanitized relative directory from an FS path ("/Users/x/Docs" or
// "C:\Users\x\Docs" or "Users/x/Docs") -> "Users/x/Docs". Drive prefixes,
// traversal segments and reserved device names are stripped; per-segment
// character sanitization matches safeBasename. Empty result means flat.
std::string safeRelativeDir(const std::string& fsPath) {
    if (fsPath.empty()) return {};
    std::string cleaned = fsPath;
    for (char& c : cleaned) {
        if (c == '\\') c = '/';
    }
    std::string out;
    size_t pos = 0;
    while (pos < cleaned.size()) {
        size_t slash = cleaned.find('/', pos);
        std::string seg = cleaned.substr(pos, (slash == std::string::npos ? cleaned.size() : slash) - pos);
        pos = (slash == std::string::npos) ? cleaned.size() : slash + 1;
        if (seg.empty() || seg == "." || seg == "..") continue;
        // Drive prefix ("C:") — keep the rest only.
        if (seg.size() == 2 && seg[1] == ':' && std::isalpha(static_cast<unsigned char>(seg[0]))) continue;
        sanitizeWindowsComponent(seg);
        // Win32 strips trailing dots/spaces on create — the directory on disk
        // would diverge from the rebuilt tree. An all-dot/space segment
        // collapses away instead of onto the parent.
        while (!seg.empty() && (seg.back() == '.' || seg.back() == ' ')) seg.pop_back();
        if (seg.empty()) continue;
        if (isReservedWindowsName(seg)) {
            const size_t dot = seg.find('.');
            if (dot == std::string::npos) seg += "_dir";
            else seg.insert(dot, "_dir");
        }
        if (!out.empty()) out += '/';
        out += seg;
    }
    return out;
}

std::string joinDestDir(const std::string& destDir, const std::string& relDir) {
    if (relDir.empty()) return destDir;
    return pathToUtf8((utf8Path(destDir) / utf8Path(relDir)).lexically_normal());
}

std::string uniqueDestPath(const std::string& destDir, const std::string& name) {
    const std::string base = safeBasename(name);
    std::error_code ec;
    std::filesystem::path first = utf8Path(destDir) / utf8Path(base);
    if (!std::filesystem::exists(first, ec) && !ec) return pathToUtf8(first);

    std::filesystem::path stem = first.stem();
    std::filesystem::path ext = first.extension();
    for (int n = 1; n < 10000; ++n) {
        std::filesystem::path candidate = utf8Path(destDir) /
            utf8Path(pathToUtf8(stem) + "_" + std::to_string(n) + pathToUtf8(ext));
        ec.clear();
        if (!std::filesystem::exists(candidate, ec) && !ec) return pathToUtf8(candidate);
    }
    return {};
}

bool destDirIsSafe(const std::string& destDir) {
    if (destDir.empty()) return false;
    try {
        // Host-independent shape semantics: the policy pins behaviour on the
        // path VALUE, so windows-shaped input must classify identically on
        // posix hosts (std::filesystem there neither treats '\' as a
        // separator nor 'C:' as a root — both checks would be bypassed).
        std::string unified = destDir;
        for (char& c : unified) {
            if (c == '\\') c = '/';
        }
        const bool driveAbs = unified.size() >= 3 &&
                              std::isalpha(static_cast<unsigned char>(unified[0])) &&
                              unified[1] == ':' && unified[2] == '/';
        const bool posixAbs = unified[0] == '/';
        if (!driveAbs && !posixAbs) return false;
        std::filesystem::path p = utf8Path(unified);
        for (const auto& part : p) {
            if (part == "..") return false;
        }
        std::string norm = pathToUtf8(p.lexically_normal());
        // lexically_normal emits the host-preferred separator — unified
        // again so the prefix checks below are literal on every host.
        for (char& c : norm) {
            if (c == '\\') c = '/';
        }
        std::string lower;
        lower.reserve(norm.size());
        for (unsigned char c : norm) lower += static_cast<char>(std::tolower(c));
        if (lower.rfind("c:/windows", 0) == 0) return false;
        if (lower.rfind("c:/program files", 0) == 0) return false;
        if (lower.rfind("c:/program files (x86)", 0) == 0) return false;
        return true;
    } catch (...) {
        return false;
    }
}

} // namespace byteback
