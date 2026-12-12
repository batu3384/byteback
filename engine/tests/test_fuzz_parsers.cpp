#include "../fuzz/fuzz_parsers_core.h"
#include "fixtures/volume_fixtures.h"

#include <gtest/gtest.h>
#include <cstdint>
#include <random>
#include <vector>

namespace {

std::vector<uint8_t> prefixed(uint8_t selector, std::vector<uint8_t> body) {
    body.insert(body.begin(), selector);
    return body;
}

std::vector<uint8_t> mutateBytes(std::vector<uint8_t> base, std::mt19937& rng) {
    if (base.size() < 2) return base;
    const int flips = static_cast<int>(rng() % 8) + 1;
    for (int i = 0; i < flips; ++i) {
        const size_t pos = 1u + static_cast<size_t>(rng() % (base.size() - 1u));
        base[pos] ^= static_cast<uint8_t>(1u << (rng() & 7u));
    }
    if ((rng() & 3u) == 0 && base.size() > 64) {
        base.resize(1u + static_cast<size_t>(rng() % (base.size() - 1u)));
    }
    return base;
}

} // namespace

TEST(ParserFuzz, MutatedFsSeedsNeverCrashOrThrow) {
    const auto fat = byteback::testfix::buildFat16Volume();
    std::vector<std::vector<uint8_t>> seeds = {
        prefixed(0, byteback::testfix::buildMbrDiskWithFatPartition(fat)),
        prefixed(1, byteback::testfix::buildNtfsDeletedResidentVolume()),
        prefixed(2, fat),
        prefixed(2, byteback::testfix::buildExFatUnallocatedVolume()),
        prefixed(3, byteback::testfix::buildExt4SlackPathVolume()),
    };

    std::mt19937 rng(0x5EED1234u);
    for (int i = 0; i < 80; ++i) {
        const auto& seed = seeds[static_cast<size_t>(i) % seeds.size()];
        const auto blob = mutateBytes(seed, rng);
        EXPECT_NO_THROW(byteback::fuzz::runFsParserFuzz(blob.data(), blob.size()));
    }
}

TEST(ParserFuzz, MutatedPreviewAndContainerSeedsNeverCrashOrThrow) {
    std::vector<std::vector<uint8_t>> seeds = {
        prefixed(1, byteback::testfix::buildMinimalValidPng()),
        prefixed(2, byteback::testfix::buildMinimalPdf()),
        prefixed(3, std::vector<uint8_t>{0x00, 0x00, 0x00, 0x18, 'f', 't', 'y', 'p', 'm', 'p', '4', '2'}),
        prefixed(5, byteback::wrapFixedVhd({0x55, 0xAA, 0x01, 0x02})),
        prefixed(5, byteback::wrapVhdx({0x01, 0x02, 0x03}, false)),
    };

    std::mt19937 rng(0xF00DCAFEu);
    for (int i = 0; i < 160; ++i) {
        const auto& seed = seeds[static_cast<size_t>(i) % seeds.size()];
        const auto blob = mutateBytes(seed, rng);
        EXPECT_NO_THROW(byteback::fuzz::runPreviewAndContainerFuzz(blob.data(), blob.size()));
    }
}
