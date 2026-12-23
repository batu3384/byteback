// Decoder-Guided Bifragmented Gap Carving (BGC 2.0) — standalone
// implementation separated from signature_engine.cpp so unit tests can link it
// without pulling in DiskReader / MemoryPool dependencies.
//
// Format-aware solvers:
//   - Unvalidated formats (gif, mpg, rtf, eps, ...): 0 attempts (instant bail).
//   - ZIP / OOXML: O(1) algebraic solver from EOCD cdOffset + forward local walk.
//   - PDF: O(1) algebraic solver from startxref/xref offset delta + object anchor.
//   - PNG: failure-point-anchored solver (chunk CRC + zlib inflate error offset)
//          with zero-copy chunk-boundary gapLen anchoring and cluster-first sweep.
//   - JPEG: failure-point-anchored solver (RST0..RST7 + invalid non-stuffed 0xFF)
//           walking backward from F_break with splice-boundary continuity scoring.
//   - Generic validated formats: cluster-first bounded fallback.
#include "byteback_carver.h"
#include "carver/file_validators.h"

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <string>
#include <unordered_set>
#include <vector>

namespace byteback {

namespace {
// CA-035: skip reassembly attempts whose copy cost exceeds this bound — with
// a huge candidate span the per-attempt span copy dominated the scan even
// inside the attempt budget.
constexpr size_t kMaxSpanCopyBytes = 64ull * 1024 * 1024;
constexpr size_t kClusterBytes = 4096u;

bool cancelled(std::atomic<bool>* isRunning) {
    return isRunning && !isRunning->load(std::memory_order_relaxed);
}

size_t alignDown(size_t v, size_t align) {
    if (align <= 1) return v;
    return (v / align) * align;
}

size_t alignUp(size_t v, size_t align) {
    if (align <= 1) return v;
    const size_t rem = v % align;
    return rem == 0 ? v : v + (align - rem);
}

void pushUniqueCandidate(std::vector<size_t>& dst, size_t v, size_t minV, size_t maxV) {
    if (v < minV || v > maxV) return;
    if (std::find(dst.begin(), dst.end(), v) == dst.end()) {
        dst.push_back(v);
    }
}

// Compute byte-distribution continuity across a JPEG splice boundary
// [gapStart - W, gapStart) vs [gapStart + gapLen, gapStart + gapLen + W)
// using the 64-bin Bhattacharyya coefficient in [0.0, 1.0].
double jpegBoundaryContinuity(const uint8_t* spanData, size_t span,
                              size_t gapStart, size_t gapLen) {
    const size_t frag2Start = gapStart + gapLen;
    if (frag2Start >= span) return 0.0;
    const size_t w = std::min<size_t>(size_t{512},
                                      std::min<size_t>(gapStart, span - frag2Start));
    if (w < 16) return 0.5;

    uint32_t h1[64]{};
    uint32_t h2[64]{};
    const uint8_t* p1 = spanData + (gapStart - w);
    const uint8_t* p2 = spanData + frag2Start;
    for (size_t i = 0; i < w; ++i) {
        ++h1[p1[i] >> 2];
        ++h2[p2[i] >> 2];
    }
    const double invW = 1.0 / static_cast<double>(w);
    double bc = 0.0;
    for (int b = 0; b < 64; ++b) {
        if (h1[b] && h2[b]) {
            bc += std::sqrt((static_cast<double>(h1[b]) * invW) *
                            (static_cast<double>(h2[b]) * invW));
        }
    }
    return std::min<double>(1.0, std::max<double>(0.0, bc));
}

// Zero-copy PNG chunk-boundary gapLen finder:
// Given a PNG span and break offset `fBreak`, locates the chunk at or
// containing `fBreak`, computes the expected next-chunk position in original
// file coordinates, and scans forward for valid CRC-verified PNG chunks
// (IEND / IDAT / ASCII chunk headers) to produce exact candidate gapLens in O(1)/O(N_scan).
std::vector<size_t> findPngAnchoredGapLens(const uint8_t* spanData, size_t span,
                                           size_t fBreak, size_t gapLimit) {
    std::vector<size_t> out;
    if (!spanData || span < 24 || fBreak < 8 || fBreak >= span) return out;

    // Walk valid chunks from byte 8 up to the broken chunk containing/at fBreak.
    size_t i = 8;
    size_t expectedNext = fBreak;
    bool haveExpectedNext = false;
    while (i + 12 <= span && i <= fBreak) {
        const uint32_t len = carver::readBe(spanData + i, 4);
        const uint8_t* type = spanData + i + 4;
        bool typeOk = true;
        for (int k = 0; k < 4; ++k) {
            const uint8_t c = type[k];
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))) {
                typeOk = false;
                break;
            }
        }
        if (!typeOk) {
            expectedNext = i;
            haveExpectedNext = true;
            break;
        }
        const uint64_t next64 = static_cast<uint64_t>(i) + 12ull + static_cast<uint64_t>(len);
        if (next64 > span) {
            // Chunk length itself runs past span (corrupted length or truncated).
            expectedNext = i;
            haveExpectedNext = true;
            break;
        }
        const size_t crcPos = static_cast<size_t>(next64) - 4;
        const uint32_t stored = carver::readBe(spanData + crcPos, 4);
        const uint32_t computed = carver::crc32(spanData + i + 4, static_cast<size_t>(len) + 4);
        if (stored != computed) {
            // Broken chunk! If fBreak landed inside its payload (zlib error),
            // the NEXT valid chunk after this one sits at `next64 + gapLen`.
            // If fBreak == i (gap started right at chunk boundary), the next
            // valid chunk sits at `i + gapLen`. Check both!
            expectedNext = static_cast<size_t>(next64);
            haveExpectedNext = true;
            break;
        }
        i = static_cast<size_t>(next64);
        if (i == fBreak) {
            expectedNext = i;
            haveExpectedNext = true;
            break;
        }
    }

    std::vector<size_t> anchors;
    if (haveExpectedNext) pushUniqueCandidate(anchors, expectedNext, 8, span - 12);
    pushUniqueCandidate(anchors, fBreak, 8, span - 12);

    static const uint8_t kIendChunk[12] = {
        0x00, 0x00, 0x00, 0x00, 'I', 'E', 'N', 'D', 0xAE, 0x42, 0x60, 0x82
    };

    for (size_t base : anchors) {
        // Fast O(1) check: if IEND sits at span - 12, then when the broken
        // chunk is the last IDAT before IEND, (span - 12) - base IS exact gapLen!
        if (span >= 12 && span - 12 > base) {
            const size_t iendOff = span - 12;
            const size_t d = iendOff - base;
            if (d > 0 && d <= gapLimit &&
                std::memcmp(spanData + iendOff, kIendChunk, sizeof(kIendChunk)) == 0) {
                pushUniqueCandidate(out, d, 1, gapLimit);
            }
        }

        // Fast memchr scan for "IDAT" / "IEND" chunk headers within [base+1, base+gapLimit].
        const size_t searchStart = base + 4; // chunk type is at chunkStart + 4
        const size_t searchEnd = std::min<size_t>(span, base + gapLimit + 8);
        size_t p = searchStart;
        while (p + 8 <= searchEnd && out.size() < 32) {
            const void* hit = std::memchr(spanData + p, 'I', searchEnd - p);
            if (!hit) break;
            p = static_cast<size_t>(static_cast<const uint8_t*>(hit) - spanData);
            if (p + 8 > span) break;
            const bool isIdat = (std::memcmp(spanData + p, "IDAT", 4) == 0);
            const bool isIend = (!isIdat && std::memcmp(spanData + p, "IEND", 4) == 0);
            if ((isIdat || isIend) && p >= base + 4) {
                const size_t chunkStart = p - 4;
                const size_t d = chunkStart - base;
                if (d > 0 && d <= gapLimit) {
                    const uint32_t cLen = carver::readBe(spanData + chunkStart, 4);
                    const uint64_t cEnd = static_cast<uint64_t>(chunkStart) + 12ull + cLen;
                    if (cEnd <= span) {
                        const uint32_t stored = carver::readBe(spanData + static_cast<size_t>(cEnd) - 4, 4);
                        const uint32_t computed = carver::crc32(spanData + p, static_cast<size_t>(cLen) + 4);
                        if (stored == computed) {
                            pushUniqueCandidate(out, d, 1, gapLimit);
                        }
                    }
                }
            }
            ++p;
        }
    }
    return out;
}

struct BgcEvaluator {
    const uint8_t* spanData = nullptr;
    size_t span = 0;
    size_t attemptBudget = 0;
    size_t attempts = 0;
    std::atomic<bool>* isRunning = nullptr;
    const std::function<int(const uint8_t*, size_t)>& validator;
    std::vector<uint8_t> reassembled;
    std::unordered_set<uint64_t> tried;

    BgcEvaluator(const uint8_t* data, size_t spanLen, size_t budget,
                 std::atomic<bool>* running,
                 const std::function<int(const uint8_t*, size_t)>& val)
        : spanData(data), span(spanLen), attemptBudget(budget),
          isRunning(running), validator(val) {
        reassembled.reserve(std::min<size_t>(spanLen, kMaxSpanCopyBytes));
    }

    bool stopped() const {
        return attempts >= attemptBudget || cancelled(isRunning);
    }

    // Returns validator score [0,100], -1 if skipped/duplicate/oversized,
    // or -2 if budget exhausted or cancelled.
    int eval(size_t localGapStart, size_t gapLen) {
        if (localGapStart == 0 || gapLen == 0 || localGapStart >= span) return -1;
        if (gapLen > span - localGapStart) return -1;
        if (attempts >= attemptBudget || cancelled(isRunning)) return -2;

        const uint64_t key = (static_cast<uint64_t>(localGapStart) << 32) |
                             static_cast<uint64_t>(gapLen & 0xFFFFFFFFull);
        if (!tried.insert(key).second) return -1;

        ++attempts;
        if (cancelled(isRunning)) return -2;

        const size_t frag2Start = localGapStart + gapLen;
        const size_t copyBytes = localGapStart + (span - frag2Start);
        if (copyBytes > kMaxSpanCopyBytes) return -1;

        reassembled.clear();
        reassembled.insert(reassembled.end(), spanData, spanData + localGapStart);
        if (frag2Start < span) {
            reassembled.insert(reassembled.end(), spanData + frag2Start, spanData + span);
        }
        return validator(reassembled.data(), reassembled.size());
    }
};

} // namespace

BgcResult bifragmentedGapCarve(const uint8_t* disk, size_t diskSize,
                               size_t headerOffset, size_t footerOffset,
                               size_t maxGapBytes,
                               const std::function<int(const uint8_t*, size_t)>& validator,
                               size_t stepBytes, size_t attemptBudget,
                               std::atomic<bool>* isRunning) {
    BgcResult out;
    if (!disk || !validator || headerOffset >= diskSize ||
        footerOffset <= headerOffset || footerOffset > diskSize) {
        return out;
    }

    const uint8_t* spanData = disk + headerOffset;
    const size_t span = footerOffset - headerOffset;
    if (span < 4 || attemptBudget == 0) return out;

    // Never burn BGC attempts on formats that lack a real structural validator
    // (e.g. .gif, .mpg, .rtf, .eps) — their validator returns a constant score.
    const std::string detectedExt = carver::detectMagicExtension(spanData, span);
    if (!detectedExt.empty() && !carver::hasStructuralValidator(detectedExt)) {
        return out;
    }

    // Caller supplies maxGapBytes (0 -> 64 KiB default). No absolute clamp.
    size_t gapLimit = maxGapBytes ? maxGapBytes : (64u * 1024u);
    if (gapLimit > span) gapLimit = span;

    if (stepBytes == 0) stepBytes = 1;
    if (stepBytes > span) stepBytes = span;

    BgcEvaluator eval(spanData, span, attemptBudget, isRunning, validator);

    auto makeFound = [&](size_t frag1Len, size_t gapLen) -> BgcResult {
        BgcResult r;
        r.found = true;
        r.frag1Len = frag1Len;
        r.gapLen = gapLen;
        return r;
    };

    // ------------------------------------------------------------------
    // 1. Algebraic O(1) ZIP / OOXML Solver
    // ------------------------------------------------------------------
    if (detectedExt == "zip") {
        size_t fBreak = 0;
        size_t exactGapLen = 0;
        if (carver::solveZipBifragmentAlgebraic(spanData, span, fBreak, exactGapLen) &&
            exactGapLen > 0 && exactGapLen <= gapLimit && exactGapLen < span) {
            const size_t maxStart = span - exactGapLen;
            std::vector<size_t> starts;
            pushUniqueCandidate(starts, fBreak, 1, maxStart);
            pushUniqueCandidate(starts, alignDown(fBreak, kClusterBytes), 1, maxStart);
            pushUniqueCandidate(starts, alignDown(fBreak, stepBytes), 1, maxStart);
            pushUniqueCandidate(starts, alignUp(fBreak, kClusterBytes), 1, maxStart);
            pushUniqueCandidate(starts, alignUp(fBreak, stepBytes), 1, maxStart);
            for (size_t k = 1; k <= 64; ++k) {
                const size_t base = alignDown(fBreak, kClusterBytes);
                if (base >= k * kClusterBytes) {
                    pushUniqueCandidate(starts, base - k * kClusterBytes, 1, maxStart);
                }
                if (base + k * kClusterBytes <= maxStart) {
                    pushUniqueCandidate(starts, base + k * kClusterBytes, 1, maxStart);
                }
            }
            for (size_t k = 1; k <= 32; ++k) {
                const size_t base = alignDown(fBreak, stepBytes);
                if (base >= k * stepBytes) {
                    pushUniqueCandidate(starts, base - k * stepBytes, 1, maxStart);
                }
                if (base + k * stepBytes <= maxStart) {
                    pushUniqueCandidate(starts, base + k * stepBytes, 1, maxStart);
                }
            }
            for (size_t s : starts) {
                const int score = eval.eval(s, exactGapLen);
                if (score == -2) return out;
                if (score >= 85) return makeFound(s, exactGapLen);
            }
            // If gap split inside a large stored (method 0) entry, walk forward
            // in cluster multiples with fixed O(1) exactGapLen.
            for (size_t s = alignUp(fBreak, kClusterBytes); s <= maxStart && !eval.stopped();
                 s += kClusterBytes) {
                const int score = eval.eval(s, exactGapLen);
                if (score == -2) return out;
                if (score >= 85) return makeFound(s, exactGapLen);
            }
        }
    }

    // ------------------------------------------------------------------
    // 2. Algebraic O(1) PDF Solver
    // ------------------------------------------------------------------
    if (detectedExt == "pdf") {
        size_t fBreak = 0;
        size_t exactGapLen = 0;
        if (carver::solvePdfBifragmentAlgebraic(spanData, span, fBreak, exactGapLen) &&
            exactGapLen > 0 && exactGapLen <= gapLimit && exactGapLen < span) {
            const size_t maxStart = span - exactGapLen;
            std::vector<size_t> starts;
            pushUniqueCandidate(starts, fBreak, 1, maxStart);
            pushUniqueCandidate(starts, alignDown(fBreak, kClusterBytes), 1, maxStart);
            pushUniqueCandidate(starts, alignDown(fBreak, stepBytes), 1, maxStart);
            pushUniqueCandidate(starts, alignUp(fBreak, kClusterBytes), 1, maxStart);
            pushUniqueCandidate(starts, alignUp(fBreak, stepBytes), 1, maxStart);
            for (size_t k = 1; k <= 64; ++k) {
                const size_t base = alignDown(fBreak, kClusterBytes);
                if (base >= k * kClusterBytes) {
                    pushUniqueCandidate(starts, base - k * kClusterBytes, 1, maxStart);
                }
                if (base + k * kClusterBytes <= maxStart) {
                    pushUniqueCandidate(starts, base + k * kClusterBytes, 1, maxStart);
                }
            }
            for (size_t k = 1; k <= 32; ++k) {
                const size_t base = alignDown(fBreak, stepBytes);
                if (base >= k * stepBytes) {
                    pushUniqueCandidate(starts, base - k * stepBytes, 1, maxStart);
                }
                if (base + k * stepBytes <= maxStart) {
                    pushUniqueCandidate(starts, base + k * stepBytes, 1, maxStart);
                }
            }
            for (size_t s : starts) {
                const int score = eval.eval(s, exactGapLen);
                if (score == -2) return out;
                if (score >= 85) return makeFound(s, exactGapLen);
            }
        }
    }

    // ------------------------------------------------------------------
    // 3. Failure-Point-Anchored PNG Solver
    // ------------------------------------------------------------------
    if (detectedExt == "png") {
        const size_t fBreak = carver::locatePngBreakOffset(spanData, span);
        if (fBreak >= 8 && fBreak < span) {
            std::vector<size_t> starts;
            if (stepBytes > 1) {
                pushUniqueCandidate(starts, alignDown(fBreak, kClusterBytes), 8, span - 1);
                pushUniqueCandidate(starts, alignDown(fBreak, stepBytes), 8, span - 1);
                pushUniqueCandidate(starts, fBreak, 8, span - 1);
            } else {
                pushUniqueCandidate(starts, fBreak, 8, span - 1);
                pushUniqueCandidate(starts, alignDown(fBreak, kClusterBytes), 8, span - 1);
            }
            pushUniqueCandidate(starts, alignUp(fBreak, kClusterBytes), 8, span - 1);
            pushUniqueCandidate(starts, alignUp(fBreak, stepBytes), 8, span - 1);
            const size_t cBase = alignDown(fBreak, kClusterBytes);
            for (size_t k = 1; k <= 64; ++k) {
                if (cBase >= k * kClusterBytes) {
                    pushUniqueCandidate(starts, cBase - k * kClusterBytes, 8, span - 1);
                }
                if (cBase + k * kClusterBytes < span) {
                    pushUniqueCandidate(starts, cBase + k * kClusterBytes, 8, span - 1);
                }
            }
            const size_t sBase = alignDown(fBreak, stepBytes);
            for (size_t k = 1; k <= 16; ++k) {
                if (sBase >= k * stepBytes) {
                    pushUniqueCandidate(starts, sBase - k * stepBytes, 8, span - 1);
                }
                if (sBase + k * stepBytes < span) {
                    pushUniqueCandidate(starts, sBase + k * stepBytes, 8, span - 1);
                }
            }

            // Phase A: zero-copy chunk-anchored exact gapLen candidates first.
            // Outer loop on anchoredLens so anchoredLens[0] (the immediate next
            // valid PNG chunk after the gap) is tested across all cluster anchors
            // before later chunk offsets.
            const std::vector<size_t> anchoredLens =
                findPngAnchoredGapLens(spanData, span, fBreak, gapLimit);
            for (size_t gLen : anchoredLens) {
                for (size_t s : starts) {
                    if (s + gLen > span) continue;
                    const int score = eval.eval(s, gLen);
                    if (score == -2) return out;
                    if (score >= 85) return makeFound(s, gLen);
                }
                if (eval.stopped()) return out;
            }

            // Phase B: cluster-aligned (4096B) gapLen sweep around F_break.
            if (gapLimit >= kClusterBytes) {
                const size_t sweepStarts = std::min<size_t>(starts.size(), size_t{24});
                for (size_t si = 0; si < sweepStarts; ++si) {
                    const size_t s = starts[si];
                    for (size_t gLen = kClusterBytes;
                         gLen <= gapLimit && s + gLen <= span && !eval.stopped();
                         gLen += kClusterBytes) {
                        const int score = eval.eval(s, gLen);
                        if (score == -2) return out;
                        if (score >= 85) return makeFound(s, gLen);
                    }
                    if (eval.stopped()) return out;
                }
            }

            // Phase C: stepBytes-aligned gapLen sweep around F_break.
            const size_t stepStarts = std::min<size_t>(starts.size(), size_t{16});
            for (size_t si = 0; si < stepStarts; ++si) {
                const size_t s = starts[si];
                for (size_t gLen = stepBytes;
                     gLen <= gapLimit && s + gLen <= span && !eval.stopped();
                     gLen += stepBytes) {
                    const int score = eval.eval(s, gLen);
                    if (score == -2) return out;
                    if (score >= 85) return makeFound(s, gLen);
                }
                if (eval.stopped()) return out;
            }
        }
    }

    // ------------------------------------------------------------------
    // 4. Failure-Point-Anchored JPEG Solver (with continuity scoring)
    // ------------------------------------------------------------------
    if (detectedExt == "jpg") {
        const size_t fBreak = carver::locateJpegBreakOffset(spanData, span);
        if (fBreak >= 2 && fBreak < span) {
            // Prioritize cluster/sector-aligned gapStart closest to (and at/before)
            // F_break so we never slice off 99% of the photo near headerOffset + 512.
            std::vector<size_t> starts;
            if (stepBytes > 1) {
                pushUniqueCandidate(starts, alignDown(fBreak, kClusterBytes), 2, span - 1);
                pushUniqueCandidate(starts, alignDown(fBreak, stepBytes), 2, span - 1);
                pushUniqueCandidate(starts, fBreak, 2, span - 1);
                pushUniqueCandidate(starts, alignUp(fBreak, stepBytes), 2, span - 1);
            } else {
                pushUniqueCandidate(starts, fBreak, 2, span - 1);
                if (fBreak + 1 < span) {
                    // Split right between 0xFF and marker byte (e.g. FF | gap | DA).
                    pushUniqueCandidate(starts, fBreak + 1, 2, span - 1);
                }
                pushUniqueCandidate(starts, alignDown(fBreak, kClusterBytes), 2, span - 1);
            }
            for (size_t k = 1; k <= 32; ++k) {
                const size_t cBase = alignDown(fBreak, kClusterBytes);
                if (cBase >= k * kClusterBytes) {
                    pushUniqueCandidate(starts, cBase - k * kClusterBytes, 2, span - 1);
                }
            }
            for (size_t k = 1; k <= 32; ++k) {
                const size_t sBase = alignDown(fBreak, stepBytes);
                if (sBase >= k * stepBytes) {
                    pushUniqueCandidate(starts, sBase - k * stepBytes, 2, span - 1);
                }
            }

            bool haveBest = false;
            BgcResult bestRes;
            double bestCombined = -1.0;
            size_t refineLeft = 64;

            auto considerJpegSplice = [&](size_t s, size_t gLen) -> bool {
                const int score = eval.eval(s, gLen);
                if (score == -2) return true; // stop search
                if (score >= 85) {
                    const double cont = jpegBoundaryContinuity(spanData, span, s, gLen);
                    const double prox = 1.0 - (static_cast<double>(s <= fBreak ? fBreak - s : s - fBreak) /
                                               static_cast<double>(std::max<size_t>(fBreak, 1)));
                    const double combined = static_cast<double>(score) + 15.0 * cont + 5.0 * std::max<double>(0.0, prox);
                    if (!haveBest || combined > bestCombined) {
                        haveBest = true;
                        bestCombined = combined;
                        bestRes = makeFound(s, gLen);
                    }
                    // Fast accept on tiny fixtures or strong continuity right at F_break.
                    if (span < kClusterBytes ||
                        (score >= 95 && cont >= 0.85 &&
                         (s <= fBreak ? (fBreak - s) : (s - fBreak)) <= kClusterBytes)) {
                        return true;
                    }
                }
                if (haveBest) {
                    if (refineLeft == 0) return true;
                    --refineLeft;
                }
                return false;
            };

            // Pass 1: cluster-aligned gapLens covering fBreak first.
            if (gapLimit >= kClusterBytes) {
                for (size_t s : starts) {
                    size_t firstLen = kClusterBytes;
                    if (s <= fBreak) {
                        const size_t need = (fBreak - s) + 1;
                        firstLen = std::max<size_t>(kClusterBytes, alignUp(need, kClusterBytes));
                    }
                    for (size_t gLen = firstLen;
                         gLen <= gapLimit && s + gLen <= span && !eval.stopped();
                         gLen += kClusterBytes) {
                        if (considerJpegSplice(s, gLen)) {
                            return haveBest ? bestRes : out;
                        }
                    }
                    // Also allow gapLens ending right at/before fBreak (e.g. out-of-order RST after gap).
                    for (size_t gLen = kClusterBytes;
                         gLen < firstLen && gLen <= gapLimit && s + gLen <= span && !eval.stopped();
                         gLen += kClusterBytes) {
                        if (considerJpegSplice(s, gLen)) {
                            return haveBest ? bestRes : out;
                        }
                    }
                    if (eval.stopped()) break;
                }
            }
            if (haveBest) return bestRes;

            // Pass 2: stepBytes-aligned gapLens covering fBreak first.
            for (size_t s : starts) {
                size_t firstLen = stepBytes;
                if (s <= fBreak) {
                    const size_t need = (fBreak - s) + 1;
                    firstLen = std::max<size_t>(stepBytes, alignUp(need, stepBytes));
                }
                for (size_t gLen = firstLen;
                     gLen <= gapLimit && s + gLen <= span && !eval.stopped();
                     gLen += stepBytes) {
                    if (considerJpegSplice(s, gLen)) {
                        return haveBest ? bestRes : out;
                    }
                }
                for (size_t gLen = stepBytes;
                     gLen < firstLen && gLen <= gapLimit && s + gLen <= span && !eval.stopped();
                     gLen += stepBytes) {
                    if (considerJpegSplice(s, gLen)) {
                        return haveBest ? bestRes : out;
                    }
                }
                if (eval.stopped()) break;
            }
            if (haveBest) return bestRes;
        }
    }

    // ------------------------------------------------------------------
    // 5. Bounded Cluster-First Fallback (other validated formats / custom tests)
    // ------------------------------------------------------------------
    if (stepBytes < kClusterBytes && span >= 2 * kClusterBytes && gapLimit >= kClusterBytes) {
        const size_t clusterCap = eval.attempts + (attemptBudget - eval.attempts) / 2;
        for (size_t localStart = kClusterBytes;
             localStart < span && eval.attempts < clusterCap && !eval.stopped();
             localStart += kClusterBytes) {
            for (size_t gLen = kClusterBytes;
                 gLen <= gapLimit && localStart + gLen <= span &&
                 eval.attempts < clusterCap && !eval.stopped();
                 gLen += kClusterBytes) {
                const int score = eval.eval(localStart, gLen);
                if (score == -2) return out;
                if (score >= 85) return makeFound(localStart, gLen);
            }
        }
    }

    for (size_t localStart = stepBytes;
         localStart < span && !eval.stopped();
         localStart += stepBytes) {
        for (size_t gLen = stepBytes;
             gLen <= gapLimit && localStart + gLen <= span && !eval.stopped();
             gLen += stepBytes) {
            const int score = eval.eval(localStart, gLen);
            if (score == -2) return out;
            if (score >= 85) return makeFound(localStart, gLen);
        }
    }
    return out;
}

BgcResult triFragmentedGapCarve(const uint8_t* disk, size_t diskSize,
                                size_t headerOffset, size_t footerOffset,
                                size_t maxGapBytes,
                                const std::function<int(const uint8_t*, size_t)>& validator,
                                size_t stepBytes, size_t attemptBudget,
                                std::atomic<bool>* isRunning) {
    BgcResult out;
    if (!disk || !validator || headerOffset >= diskSize ||
        footerOffset <= headerOffset || footerOffset > diskSize) {
        return out;
    }
    const uint8_t* spanData = disk + headerOffset;
    const size_t span = footerOffset - headerOffset;
    if (span < 8 || attemptBudget == 0) return out;

    // Never waste tri-fragmented attempts on unvalidated formats.
    const std::string detectedExt = carver::detectMagicExtension(spanData, span);
    if (!detectedExt.empty() && !carver::hasStructuralValidator(detectedExt)) {
        return out;
    }

    size_t gapLimit = maxGapBytes ? maxGapBytes : (64u * 1024u);
    if (gapLimit > span) gapLimit = span;
    if (stepBytes == 0) stepBytes = 1;
    if (stepBytes > span) stepBytes = span;

    std::vector<uint8_t> reassembled;
    reassembled.reserve(std::min<size_t>(span, kMaxSpanCopyBytes));
    size_t attempts = 0;

    for (size_t g1Start = headerOffset + stepBytes; g1Start < footerOffset && attempts < attemptBudget;
         g1Start += stepBytes) {
        for (size_t g1Len = stepBytes; g1Len <= gapLimit && g1Start + g1Len < footerOffset; g1Len += stepBytes) {
            const size_t afterG1 = g1Start + g1Len;
            for (size_t g2Start = afterG1 + stepBytes; g2Start < footerOffset && attempts < attemptBudget;
                 g2Start += stepBytes) {
                for (size_t g2Len = stepBytes; g2Len <= gapLimit && g2Start + g2Len <= footerOffset;
                     g2Len += stepBytes) {
                    // CA-021: check the budget in the innermost loop too.
                    if (attempts >= attemptBudget) return out;
                    ++attempts;
                    if (cancelled(isRunning)) return out;
                    const size_t copyBytes = (g1Start - headerOffset) + (g2Start - afterG1) +
                                             (footerOffset - (g2Start + g2Len));
                    if (copyBytes > kMaxSpanCopyBytes) continue;
                    reassembled.clear();
                    reassembled.insert(reassembled.end(), disk + headerOffset, disk + g1Start);
                    reassembled.insert(reassembled.end(), disk + afterG1, disk + g2Start);
                    reassembled.insert(reassembled.end(), disk + (g2Start + g2Len), disk + footerOffset);
                    const int score = validator(reassembled.data(), reassembled.size());
                    if (score >= 85) {
                        out.found = true;
                        out.frag1Len = g1Start - headerOffset;
                        out.gapLen = g1Len;
                        out.frag2Len = g2Start - afterG1;
                        out.gap2Len = g2Len;
                        return out;
                    }
                }
            }
        }
    }
    return out;
}

} // namespace byteback
