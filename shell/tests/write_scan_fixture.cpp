#include "fixtures/volume_fixtures.h"

#include <fstream>
#include <iostream>

int main(int argc, char* argv[])
{
    if (argc != 2) {
        std::cerr << "usage: write_scan_fixture <output-image>\n";
        return 2;
    }

    const auto volume = byteback::testfix::buildFat16Volume();
    const auto disk = byteback::testfix::buildMbrDiskWithFatPartition(volume, 2048);

    std::ofstream out(argv[1], std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(disk.data()), static_cast<std::streamsize>(disk.size()));
    out.close();
    if (!out) {
        std::cerr << "could not write fixture image: " << argv[1] << "\n";
        return 1;
    }

    std::cout << "fixture=" << argv[1] << "\n";
    return 0;
}
