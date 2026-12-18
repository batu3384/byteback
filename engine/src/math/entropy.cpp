#include "math/entropy_calculator.h"
#include <algorithm>
#include <cmath>
#include <cstdint>

namespace byteback {
namespace math {

double calculateEntropy(const uint8_t* data, size_t size) {
    if (size == 0 || data == nullptr) {
        return 0.0;
    }

    // 4-way unrolled independent histogram banks eliminate store-to-load
    // forwarding stalls on repeated adjacent byte runs (e.g. zeros / text).
    uint64_t c0[256] = {};
    uint64_t c1[256] = {};
    uint64_t c2[256] = {};
    uint64_t c3[256] = {};

    size_t i = 0;
    for (; i + 4 <= size; i += 4) {
        ++c0[data[i]];
        ++c1[data[i + 1]];
        ++c2[data[i + 2]];
        ++c3[data[i + 3]];
    }
    for (; i < size; ++i) {
        ++c0[data[i]];
    }

    double entropy = 0.0;
    const double invSize = 1.0 / static_cast<double>(size);
    for (int b = 0; b < 256; ++b) {
        const uint64_t cnt = c0[b] + c1[b] + c2[b] + c3[b];
        if (cnt > 0) {
            const double p = static_cast<double>(cnt) * invSize;
            entropy -= p * std::log2(p);
        }
    }

    return std::clamp(entropy, 0.0, 8.0);
}

} // namespace math
} // namespace byteback
