#include "fixtures/volume_fixtures.h"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

namespace {

// Expand the real FAT16 fixture instead of inventing a separate filesystem,
// preserving its boot/FAT/root format and TEST.TXT payload.
// The larger root/data area gives lifecycle tests enough metadata work that a
// pause requested after the first streamed batch reliably lands before the
// metadata checkpoint completes.
std::vector<uint8_t> buildLifecycleVolume()
{
    using byteback::testfix::writeLe16;
    using byteback::testfix::writeLe32;

    std::vector<uint8_t> img = byteback::testfix::buildFat16Volume();
    byteback::testfix::TestFatBpb base{};
    std::memcpy(&base, img.data(), sizeof(base));
    constexpr uint32_t ss = 512;
    // 4380 keeps the expanded volume inside the original 16-sector FATs
    // while preserving FAT16's minimum cluster count.
    constexpr uint32_t totalSectors = 4380;
    constexpr uint16_t rootEntries = 4096;
    const uint32_t fatStart = base.reservedSectors;
    const uint32_t rootStart = fatStart + base.numFats * base.fatSize16;
    const uint32_t rootSectors = rootEntries * 32 / ss;
    const uint32_t dataStart = rootStart + rootSectors;
    const uint32_t oldRootSectors = (base.rootEntryCount * 32 + ss - 1) / ss;
    const uint32_t oldDataStart = rootStart + oldRootSectors;
    constexpr int fileCount = 2500;

    img.resize(totalSectors * ss, 0);
    writeLe32(img, 32, totalSectors);       // BPB totalSectors32
    writeLe16(img, 17, rootEntries);        // BPB rootEntryCount

    // Sector 34 belonged to cluster 2 in the original one-sector-root layout;
    // in the expanded layout it is root-directory space and must not parse as
    // a garbage dirent.
    std::fill(img.begin() + oldDataStart * ss,
              img.begin() + (oldDataStart + 1) * ss, 0);
    const char payload[] = "Hello FAT16";
    std::memcpy(img.data() + dataStart * ss, payload, sizeof(payload) - 1);

    for (int i = 1; i < fileCount; ++i) {
        const uint16_t cluster = static_cast<uint16_t>(2 + i);
        const size_t entry = rootStart * ss + static_cast<size_t>(i) * 32;
        char name[12] = {};
        std::snprintf(name, sizeof(name), "F%07dTXT", i);
        std::memcpy(img.data() + entry, name, 11);
        img[entry + 11] = 0x20;
        writeLe16(img, entry + 26, cluster);
        writeLe32(img, entry + 28, 1);

        for (uint32_t fat = 0; fat < base.numFats; ++fat) {
            writeLe16(img, (fatStart + fat * base.fatSize16) * ss + cluster * 2, 0xFFFF);
        }
        img[dataStart * ss + static_cast<size_t>(cluster - 2) * ss] =
            static_cast<uint8_t>('A' + (i % 26));
    }
    return img;
}

bool writeImage(const std::vector<uint8_t>& disk, const char* path)
{
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(disk.data()), static_cast<std::streamsize>(disk.size()));
    out.close();
    return static_cast<bool>(out);
}

} // namespace

int main(int argc, char* argv[])
{
    if (argc != 2 && argc != 3) {
        std::cerr << "usage: write_scan_fixture <output-image> [--lifecycle]\n";
        return 2;
    }
    const bool lifecycle = argc == 3 && std::string(argv[2]) == "--lifecycle";
    if (argc == 3 && !lifecycle) {
        std::cerr << "usage: write_scan_fixture <output-image> [--lifecycle]\n";
        return 2;
    }

    const auto volume = lifecycle ? buildLifecycleVolume() : byteback::testfix::buildFat16Volume();
    const auto disk = byteback::testfix::buildMbrDiskWithFatPartition(volume, 2048);

    if (!writeImage(disk, argv[1])) {
        std::cerr << "could not write fixture image: " << argv[1] << "\n";
        return 1;
    }

    std::cout << "fixture=" << argv[1] << "\n";
    return 0;
}
