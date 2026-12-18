// Native unit tests for the RAID 6 GF(2^8) arithmetic (virtual_raid.cpp).
//
// The Q-syndrome math is what makes double-disk reconstruction possible; a
// wrong constant here silently corrupts every recovered byte. We verify the
// field axioms and the exact striping/recovery algebra against hand-computed
// vectors.
//
// Run with:
//   cmake -S engine -B engine/build -DBYTEBACK_BUILD_TESTS=ON
//   cmake --build engine/build --config Release --target byteback_tests
//   ctest --test-dir engine/build --output-on-failure
#include "fs/raid6_math.h"
#include "fs/raid_layout.h"
#include "fs/virtual_raid.h"
#include "math/entropy_calculator.h"

#include <gtest/gtest.h>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <thread>
#include <vector>

using namespace byteback::raid6_math;

TEST(GfMath, IdentityAndZero) {
    // Multiplicative identity: a * 1 = a
    for (int a = 0; a < 256; ++a) {
        EXPECT_EQ(gfMul(static_cast<uint8_t>(a), 1), static_cast<uint8_t>(a));
        EXPECT_EQ(gfMul(1, static_cast<uint8_t>(a)), static_cast<uint8_t>(a));
        // Absorbing zero
        EXPECT_EQ(gfMul(static_cast<uint8_t>(a), 0), 0);
    }
}

TEST(GfMath, CommutativeAndAssociative) {
    // Spot-check a sample of the 256x256 table for the axioms.
    for (int a = 1; a < 256; a += 37) {
        for (int b = 1; b < 256; b += 41) {
            uint8_t x = static_cast<uint8_t>(a), y = static_cast<uint8_t>(b);
            EXPECT_EQ(gfMul(x, y), gfMul(y, x)); // commutative
            uint8_t z = static_cast<uint8_t>((a * 7 + b * 3) & 0xFF);
            EXPECT_EQ(gfMul(gfMul(x, y), z), gfMul(x, gfMul(y, z))); // associative
        }
    }
}

TEST(GfMath, GeneratorPowersMatchExpTable) {
    // g = 2. gfPow(e) must equal 2^e in the field for a sample of exponents.
    // Cross-check a few known values: 2^8 == 0x1D under poly 0x11D
    // (x^8 = x^4+x^3+x^2+1 mod poly).
    EXPECT_EQ(gfPow(0), 1);
    EXPECT_EQ(gfPow(1), 2);
    EXPECT_EQ(gfPow(8), 0x1D);
    EXPECT_EQ(gfPow(255), 1); // full cycle: g^255 = 1
    // Periodicity: g^(e+255) = g^e
    EXPECT_EQ(gfPow(100), gfPow(100 + 255));
}

TEST(GfMath, InverseAndDivisionRoundTrip) {
    // a * a^-1 = 1 and a / b * b = a for nonzero elements.
    for (int a = 1; a < 256; a += 11) {
        for (int b = 1; b < 256; b += 13) {
            uint8_t x = static_cast<uint8_t>(a), y = static_cast<uint8_t>(b);
            uint8_t q = gfDiv(x, y);
            EXPECT_EQ(gfMul(q, y), x); // (x/y)*y = x
        }
    }
}

TEST(GfMath, DivisionByZeroThrows) {
    EXPECT_THROW(gfDiv(5, 0), std::invalid_argument);
}

TEST(GfMath, StripeRecoveryAlgebra) {
    // Reproduce the exact 2-disk recovery computation used in read_raid6:
    //   P' = X_i ^ X_j              (XOR of the two lost blocks)
    //   Q' = X_i*g^i ^ X_j*g^j      (Q-syndrome of the two lost blocks)
    //   X_i = (P'*g^j ^ Q') / (g^i ^ g^j)
    //   X_j = P' ^ X_i
    // Pick slot indices and block bytes and verify we recover the originals.
    int si = 3, sj = 7;
    uint8_t xi = 0xA7, xj = 0x5C;

    uint8_t gi = gfPow(si), gj = gfPow(sj);
    uint8_t p = xi ^ xj;
    uint8_t q = gfMul(xi, gi) ^ gfMul(xj, gj);

    uint8_t denom = gi ^ gj;
    ASSERT_NE(denom, 0);

    uint8_t num = gfMul(gj, p) ^ q;
    uint8_t recoveredXi = gfDiv(num, denom);
    uint8_t recoveredXj = p ^ recoveredXi;

    EXPECT_EQ(recoveredXi, xi);
    EXPECT_EQ(recoveredXj, xj);
}

TEST(GfMath, StripeRecoveryAcrossManyVectors) {
    // Exhaustive-ish sweep over random-ish slots and bytes: every case must
    // round-trip. This is the property that matters for real reconstructions.
    int slots[] = {0, 1, 2, 5, 9, 14, 20};
    uint8_t vals[] = {0x00, 0x01, 0xFF, 0xA7, 0x5C, 0x93, 0x33};
    for (int si : slots) {
        for (int sj : slots) {
            if (si == sj) continue;
            for (uint8_t xi : vals) {
                for (uint8_t xj : vals) {
                    uint8_t gi = gfPow(si), gj = gfPow(sj);
                    uint8_t p = xi ^ xj;
                    uint8_t q = gfMul(xi, gi) ^ gfMul(xj, gj);
                    uint8_t denom = gi ^ gj;
                    ASSERT_NE(denom, 0);
                    uint8_t num = gfMul(gj, p) ^ q;
                    EXPECT_EQ(gfDiv(num, denom), xi);
                    EXPECT_EQ(p ^ gfDiv(num, denom), xj);
                }
            }
        }
    }
}

TEST(GfMath, SimdRegionPrimitivesMatchScalarAcrossLengthsAndAlignments) {
    const size_t lengths[] = {0, 1, 2, 7, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 127, 128, 129, 4096, 4113};
    const uint8_t coeffs[] = {0x00, 0x01, 0x02, 0x04, 0x1D, 0x53, 0x80, 0xA5, 0xFF};
    const size_t misaligns[] = {0, 1, 3, 7};

    for (size_t align : misaligns) {
        for (size_t len : lengths) {
            std::vector<uint8_t> srcBuf(len + align + 16);
            std::vector<uint8_t> dstInit(len + align + 16);
            for (size_t i = 0; i < srcBuf.size(); ++i) {
                srcBuf[i] = static_cast<uint8_t>((i * 73u + 19u) & 0xFFu);
                dstInit[i] = static_cast<uint8_t>((i * 41u + 7u) & 0xFFu);
            }
            const uint8_t* src = srcBuf.data() + align;

            // xorRegion check
            {
                std::vector<uint8_t> got = dstInit;
                std::vector<uint8_t> exp = dstInit;
                xorRegion(got.data() + align, src, len);
                for (size_t i = 0; i < len; ++i) exp[align + i] ^= src[i];
                EXPECT_EQ(got, exp) << "xorRegion len=" << len << " align=" << align;
            }

            // gfMulRegion & gfMulXorRegion & in-place gfMulRegion
            for (uint8_t c : coeffs) {
                std::vector<uint8_t> gotMul = dstInit;
                std::vector<uint8_t> expMul = dstInit;
                gfMulRegion(gotMul.data() + align, src, c, len);
                for (size_t i = 0; i < len; ++i) expMul[align + i] = gfMul(src[i], c);
                EXPECT_EQ(gotMul, expMul) << "gfMulRegion c=" << int(c) << " len=" << len;

                // In-place dst == src
                std::vector<uint8_t> inPlace = srcBuf;
                gfMulRegion(inPlace.data() + align, inPlace.data() + align, c, len);
                for (size_t i = 0; i < len; ++i) {
                    EXPECT_EQ(inPlace[align + i], gfMul(src[i], c));
                }

                std::vector<uint8_t> gotAcc = dstInit;
                std::vector<uint8_t> expAcc = dstInit;
                gfMulXorRegion(gotAcc.data() + align, src, c, len);
                for (size_t i = 0; i < len; ++i) expAcc[align + i] ^= gfMul(src[i], c);
                EXPECT_EQ(gotAcc, expAcc) << "gfMulXorRegion c=" << int(c) << " len=" << len;
            }
        }
    }
}

TEST(GfMath, DdfHardwareRaid6QSlotAndDualErasureRecovery) {
    using namespace byteback;
    // N=5, stripe 2 (LeftAsymmetric): P=2, Q=3, data disks = {0, 1, 4}.
    // Linux md slots: disk 4 -> 0, disk 0 -> 1, disk 1 -> 2.
    // SNIA DDF slots: Q = XOR_{i != P,Q} 2^i * D_i => disk 0 -> 0, disk 1 -> 1, disk 4 -> 4.
    EXPECT_EQ(raid_layout::raid6QSlot(2, 0, 5, raid_layout::Raid5Algorithm::LeftAsymmetric, true), 0u);
    EXPECT_EQ(raid_layout::raid6QSlot(2, 1, 5, raid_layout::Raid5Algorithm::LeftAsymmetric, true), 1u);
    EXPECT_EQ(raid_layout::raid6QSlot(2, 4, 5, raid_layout::Raid5Algorithm::LeftAsymmetric, true), 4u);
    EXPECT_NE(raid_layout::raid6QSlot(2, 4, 5, raid_layout::Raid5Algorithm::LeftAsymmetric, true),
              raid_layout::raid6QSlot(2, 4, 5, raid_layout::Raid5Algorithm::LeftAsymmetric, false));

    constexpr uint32_t kN = 5;
    constexpr size_t kBlk = 4096;
    constexpr size_t kStripes = 6;
    std::vector<uint8_t> logical(kStripes * (kN - 2) * kBlk);
    for (size_t i = 0; i < logical.size(); ++i) {
        logical[i] = static_cast<uint8_t>((i * 37u + 13u) ^ (i >> 8));
    }

    std::vector<std::vector<uint8_t>> disks(kN, std::vector<uint8_t>(kStripes * kBlk, 0));
    for (size_t s = 0; s < kStripes; ++s) {
        const auto pq = raid_layout::raid6Disks(s, kN, raid_layout::Raid5Algorithm::LeftAsymmetric);
        for (uint32_t j = 0; j < kN - 2; ++j) {
            const uint32_t d = raid_layout::raid6DataDisk(s, j, kN, raid_layout::Raid5Algorithm::LeftAsymmetric);
            const uint8_t* src = logical.data() + (s * (kN - 2) + j) * kBlk;
            std::memcpy(disks[d].data() + s * kBlk, src, kBlk);
            xorRegion(disks[pq.pDisk].data() + s * kBlk, src, kBlk);
            // SNIA DDF Q: 2^d * D_d
            gfMulXorRegion(disks[pq.qDisk].data() + s * kBlk, src, gfPow(static_cast<int>(d)), kBlk);
        }
    }

    auto raid = VirtualRaid::fromImages(RaidLevel::RAID6, disks, kBlk);
    raid.setDdfLayout(true);
    EXPECT_TRUE(raid.ddfLayout());
    EXPECT_EQ(raid.read(0, logical.size()), logical);

    // Fail two data disks simultaneously -> dual erasure recovery via P + DDF Q
    raid.fail_disk(0);
    raid.fail_disk(4);
    EXPECT_EQ(raid.read(0, logical.size()), logical);

    // Negative check: Linux md Q ordering (ddfLayout=false) MUST NOT recover DDF Q correctly
    auto mdRaid = VirtualRaid::fromImages(RaidLevel::RAID6, disks, kBlk);
    mdRaid.fail_disk(0);
    mdRaid.fail_disk(4);
    EXPECT_NE(mdRaid.read(0, logical.size()), logical);
}

TEST(GfMath, VirtualRaidConcurrentReadsWithFailDisk) {
    using namespace byteback;
    constexpr uint32_t kN = 4;
    constexpr size_t kBlk = 4096;
    constexpr size_t kStripes = 8;
    std::vector<uint8_t> logical(kStripes * (kN - 2) * kBlk);
    for (size_t i = 0; i < logical.size(); ++i) logical[i] = static_cast<uint8_t>((i * 53u + 11u) & 0xFFu);

    std::vector<std::vector<uint8_t>> disks(kN, std::vector<uint8_t>(kStripes * kBlk, 0));
    for (size_t s = 0; s < kStripes; ++s) {
        const auto pq = raid_layout::raid6Disks(s, kN);
        for (uint32_t j = 0; j < kN - 2; ++j) {
            const uint32_t d = raid_layout::raid6DataDisk(s, j, kN);
            const uint8_t* src = logical.data() + (s * (kN - 2) + j) * kBlk;
            std::memcpy(disks[d].data() + s * kBlk, src, kBlk);
            xorRegion(disks[pq.pDisk].data() + s * kBlk, src, kBlk);
            const uint8_t c = gfPow(static_cast<int>(raid_layout::raid6QSlot(s, d, kN)));
            gfMulXorRegion(disks[pq.qDisk].data() + s * kBlk, src, c, kBlk);
        }
    }

    auto raid = std::make_shared<VirtualRaid>(VirtualRaid::fromImages(RaidLevel::RAID6, disks, kBlk));
    std::atomic<bool> ok{true};
    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&, t]() {
            for (int iter = 0; iter < 16; ++iter) {
                auto got = raid->read(0, logical.size());
                if (got != logical) ok.store(false);
                (void)raid->is_disk_active(static_cast<size_t>(t % 4));
            }
        });
    }
    raid->fail_disk(1);
    raid->fail_disk(2);
    for (auto& th : threads) th.join();
    EXPECT_TRUE(ok.load());
    EXPECT_FALSE(raid->is_disk_active(1));
    EXPECT_FALSE(raid->is_disk_active(2));
}

TEST(GfMath, EntropyFourWayUnrolledMatchesReferenceAndClampsBounds) {
    // Odd lengths (including <4 tail) and full uniform distribution
    std::vector<uint8_t> uniform(256 * 17);
    for (size_t i = 0; i < uniform.size(); ++i) uniform[i] = static_cast<uint8_t>(i & 0xFFu);
    const double uEnt = byteback::math::calculateEntropy(uniform.data(), uniform.size());
    EXPECT_GE(uEnt, 7.999999);
    EXPECT_LE(uEnt, 8.0);

    std::vector<uint8_t> odd(1027);
    for (size_t i = 0; i < odd.size(); ++i) odd[i] = static_cast<uint8_t>((i * 19u + 3u) % 37u);
    uint64_t refCounts[256] = {};
    for (uint8_t b : odd) ++refCounts[b];
    double refEnt = 0.0;
    for (int b = 0; b < 256; ++b) {
        if (refCounts[b] > 0) {
            const double p = static_cast<double>(refCounts[b]) / static_cast<double>(odd.size());
            refEnt -= p * std::log2(p);
        }
    }
    EXPECT_NEAR(byteback::math::calculateEntropy(odd.data(), odd.size()), refEnt, 1e-12);
}
