#pragma once
#ifndef _WIN32
// POSIX volume topology helpers shared by the facade's drive enumeration and
// the evidence-disk write guard (Phase 5A). Linux resolution goes through
// /sys/block + /proc/self/mountinfo; macOS through /dev/diskN naming.

#include <optional>
#include <string>
#include <vector>

namespace byteback::posixmap {

// Whole-disk device names without the /dev prefix, sorted — the index of a
// name in this list IS the facade's drive index on POSIX. Linux: /sys/block
// minus virtual devices (loop/ram/zram/dm). macOS: diskN.
std::vector<std::string> blockDeviceNames();

// Index of a device name in blockDeviceNames(), or -1.
int indexForDeviceName(const std::string& name);

// Strip a partition suffix: sda1->sda, nvme0n1p2->nvme0n1, mmcblk0p1->mmcblk0,
// disk1s2->disk1. Returns the input unchanged when it is already a whole disk.
std::string wholeDiskName(const std::string& partitionName);

// Resolve the block device backing the filesystem that hosts `absPath`
// (Linux: /proc/self/mountinfo longest-prefix match + st_dev major:minor;
// macOS: statfs source device). Empty when unresolvable (tmpfs, network,
// synthetic mounts are never evidence — callers treat empty as "not a
// physical disk", which is the safe direction for the write guard ONLY when
// paired with the overlap check's fail-closed semantics).
std::string backingDeviceForPath(const std::string& absPath);

// Drive indices backing the given canonical directory, or nullopt when the
// destination is not on a physical block device at all. A multi-device
// backing (mdadm/lvm) resolves to the dm device's slaves when visible in
// sysfs; single-disk is the common case.
std::optional<std::vector<int>> diskNumbersForDir(const std::string& canonicalDir);

} // namespace byteback::posixmap
#endif
