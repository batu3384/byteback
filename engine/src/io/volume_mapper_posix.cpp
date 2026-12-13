#ifndef _WIN32
// volume_mapper_posix.cpp — see the header for the contract. Linux evidence
// protection depends on /proc/self/mountinfo + sysfs, both stable kernel
// interfaces; macOS depends on the /dev/diskNsM naming convention.
#include "io/volume_mapper_posix.h"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>
#include <string>
#include <sys/stat.h>

#ifdef __linux__
#include <dirent.h>
#include <unistd.h>
#elif defined(__APPLE__)
#include <dirent.h>
#include <sys/param.h>
#include <sys/mount.h>
#endif

namespace byteback::posixmap {

std::vector<std::string> blockDeviceNames() {
    std::vector<std::string> out;
#ifdef __linux__
    DIR* d = opendir("/sys/block");
    if (!d) return out;
    while (dirent* ent = readdir(d)) {
        const std::string name = ent->d_name;
        if (name.empty() || name[0] == '.') continue;
        if (name.compare(0, 4, "loop") == 0 || name.compare(0, 3, "ram") == 0 ||
            name.compare(0, 4, "zram") == 0 || name.compare(0, 3, "dm-") == 0)
            continue;
        out.push_back(name);
    }
    closedir(d);
#elif defined(__APPLE__)
    DIR* d = opendir("/dev");
    if (!d) return out;
    while (dirent* ent = readdir(d)) {
        const std::string name = ent->d_name;
        if (name.compare(0, 4, "disk") != 0) continue;
        const char* tail = name.c_str() + 4;
        if (*tail == '\0') continue;
        bool digitsOnly = true;
        for (const char* c = tail; *c; ++c) {
            if (*c < '0' || *c > '9') { digitsOnly = false; break; }
        }
        if (digitsOnly) out.push_back(name);
    }
    closedir(d);
#endif
    std::sort(out.begin(), out.end());
    return out;
}

int indexForDeviceName(const std::string& name) {
    const auto names = blockDeviceNames();
    for (size_t i = 0; i < names.size(); ++i) {
        if (names[i] == name) return static_cast<int>(i);
    }
    return -1;
}

std::string wholeDiskName(const std::string& partitionName) {
    std::string n = partitionName;
    const auto slash = n.find_last_of('/');
    if (slash != std::string::npos) n = n.substr(slash + 1);
#ifdef __APPLE__
    // diskNsM -> diskN
    const auto sPos = n.find('s', 4);
    if (n.compare(0, 4, "disk") == 0 && sPos != std::string::npos) return n.substr(0, sPos);
    return n;
#else
    // Already a whole disk (unpartitioned device, dm/md slaves) — keep it.
    // Without this, trailing-digit whole disks like nvme0n1 would get their
    // final digit stripped below.
    {
        const std::string sysPath = "/sys/block/" + n;
        if (access(sysPath.c_str(), F_OK) == 0) return n;
    }
    // nvme0n1p2/mmcblk0p1 -> drop the 'pN' partition suffix.
    if (n.size() > 2) {
        const auto pPos = n.find_last_of('p');
        if (pPos != std::string::npos && pPos > 0 && pPos + 1 < n.size() &&
            std::all_of(n.begin() + static_cast<ptrdiff_t>(pPos) + 1, n.end(),
                        [](char c) { return std::isdigit(static_cast<unsigned char>(c)) != 0; })) {
            const char before = n[pPos - 1];
            // The p-suffix form only exists on base names ending in a digit
            // (nvme0n1, mmcblk0); sda1-style names never carry it.
            if (std::isdigit(static_cast<unsigned char>(before)) != 0) return n.substr(0, pPos);
        }
    }
    // sda1/sdb12/vda2 -> drop trailing digits.
    size_t end = n.size();
    while (end > 0 && std::isdigit(static_cast<unsigned char>(n[end - 1])) != 0) --end;
    if (end < n.size() && end > 0) return n.substr(0, end);
    return n;
#endif
}

#ifdef __linux__
namespace {

// /proc/self/mountinfo row: "maj:min ... mountpoint ... - fstype source ..."
// Find the longest mountpoint prefix of absPath and return its source field.
std::string mountinfoSource(const std::string& absPath) {
    std::ifstream in("/proc/self/mountinfo");
    if (!in) return {};
    std::string best;
    std::string bestSource;
    std::string line;
    while (std::getline(in, line)) {
        std::istringstream ls(line);
        std::string id, majmin, root, mountpoint;
        if (!(ls >> id >> majmin >> root >> mountpoint)) continue;
        // Mountpoint escapes spaces as \040 — decode the common ones.
        for (size_t pos = 0; (pos = mountpoint.find("\\040", pos)) != std::string::npos;)
            mountpoint.replace(pos, 4, " ");
        if (mountpoint.empty() || mountpoint[0] != '/') continue;
        const bool prefix = absPath == mountpoint ||
            (absPath.size() > mountpoint.size() && absPath.compare(0, mountpoint.size(), mountpoint) == 0 &&
             (mountpoint == "/" || absPath[mountpoint.size()] == '/'));
        if (!prefix || mountpoint.size() < best.size()) continue;
        // Skip to the '-' separator, then fstype + source.
        std::string token;
        std::string fstype, source;
        bool pastSep = false;
        while (ls >> token) {
            if (!pastSep) {
                if (token == "-") pastSep = true;
                continue;
            }
            if (fstype.empty()) {
                fstype = token;
            } else {
                source = token;
                break;
            }
        }
        best = mountpoint;
        bestSource = source;
    }
    return bestSource;
}

// Resolve a /dev source to its whole-disk device name. Partitions resolve to
// their parent via the sysfs symlink; device-mapper nodes resolve to their
// slaves so a scan database on an LVM volume still maps to physical evidence.
void expandSlaves(const std::string& dmName, std::vector<std::string>& out) {
    const std::string slavesDir = "/sys/block/" + dmName + "/slaves";
    DIR* d = opendir(slavesDir.c_str());
    if (!d) return;
    while (dirent* ent = readdir(d)) {
        const std::string name = ent->d_name;
        if (!name.empty() && name[0] != '.') out.push_back(wholeDiskName(name));
    }
    closedir(d);
}

} // namespace
#endif

std::string backingDeviceForPath(const std::string& absPath) {
#ifdef __linux__
    return mountinfoSource(absPath);
#elif defined(__APPLE__)
    struct statfs sb {};
    if (statfs(absPath.c_str(), &sb) != 0) return {};
    return sb.f_mntfromname; // "/dev/disk1s2" or a synthetic filesystem name
#else
    (void)absPath;
    return {};
#endif
}

std::optional<std::vector<int>> diskNumbersForDir(const std::string& canonicalDir) {
    const std::string source = backingDeviceForPath(canonicalDir);
    if (source.compare(0, 5, "/dev/") != 0) return std::nullopt;
    std::string name = source.substr(5);
#ifdef __linux__
    // A dm-N or mdN source fans out to physical slaves when visible.
    if (name.compare(0, 3, "dm-") == 0) {
        std::vector<std::string> slaves;
        expandSlaves(name, slaves);
        if (slaves.empty()) return std::nullopt;
        std::vector<int> indices;
        for (const std::string& slave : slaves) {
            const int idx = indexForDeviceName(slave);
            if (idx < 0) return std::nullopt;
            indices.push_back(idx);
        }
        return indices;
    }
#endif
    const std::string disk = wholeDiskName(name);
    const int idx = indexForDeviceName(disk);
    if (idx < 0) return std::nullopt;
    return std::vector<int>{idx};
}

} // namespace byteback::posixmap
#endif
