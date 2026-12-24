#include "forensic/sqlite_forensics.h"
#include "recovery/path_util.h"
#include "../../third_party/sqlite3.h"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <limits>
#include <map>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace byteback {
namespace forensic {
namespace {

constexpr size_t kMaxOverflowPayloadBytes = 256u * 1024u;
constexpr size_t kMaxOverflowPages = 256u;
constexpr uint32_t kMaxSqlitePages = 0xFFFFFFFEu;

uint16_t rdLe16(const uint8_t* p) {
    return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) |
                                 (static_cast<uint16_t>(p[1]) << 8));
}

uint16_t rdBe16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

uint32_t rdLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint32_t rdBe32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

// SQLite File Format §4.1-§4.2 exact cumulative WAL checksum algorithm.
void walChecksumBytes(const uint8_t* data, size_t nBytes, bool bigEndian, uint32_t s[2]) {
    uint32_t s0 = s[0];
    uint32_t s1 = s[1];
    for (size_t i = 0; i + 8u <= nBytes; i += 8u) {
        const uint32_t x0 = bigEndian ? rdBe32(data + i) : rdLe32(data + i);
        const uint32_t x1 = bigEndian ? rdBe32(data + i + 4u) : rdLe32(data + i + 4u);
        s0 += x0 + s1;
        s1 += x1 + s0;
    }
    s[0] = s0;
    s[1] = s1;
}

// SQLite Huffman-like big-endian base-128 varint (1..9 bytes).
bool readSqliteVarint(const uint8_t* data, size_t len, size_t& pos, uint64_t& valOut) {
    valOut = 0;
    for (int i = 0; i < 9; ++i) {
        if (pos >= len) return false;
        const uint8_t b = data[pos++];
        if (i == 8) {
            valOut = (valOut << 8) | b;
            return true;
        }
        valOut = (valOut << 7) | (b & 0x7Fu);
        if ((b & 0x80u) == 0) return true;
    }
    return true;
}

size_t serialTypeSize(uint64_t st) {
    switch (st) {
    case 0: return 0;
    case 1: return 1;
    case 2: return 2;
    case 3: return 3;
    case 4: return 4;
    case 5: return 6;
    case 6: return 8;
    case 7: return 8;
    case 8: return 0;
    case 9: return 0;
    case 10: case 11: return 0;
    default:
        return static_cast<size_t>((st >= 12u) ? ((st - 12u) / 2u) : 0u);
    }
}

void appendUtf8CodePoint(uint32_t cp, std::string& out) {
    if (cp < 0x80u) {
        out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800u) {
        out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp < 0x10000u) {
        out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0x10FFFFu) {
        out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
        out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
}

bool decodeUtf8CodePoint(const uint8_t* p, size_t n, size_t& pos, uint32_t& cpOut) {
    if (pos >= n) return false;
    const uint8_t c0 = p[pos];
    if (c0 < 0x80u) {
        cpOut = c0;
        ++pos;
        return true;
    }
    if (c0 >= 0xC2u && c0 <= 0xDFu) {
        if (pos + 1u >= n) return false;
        const uint8_t c1 = p[pos + 1u];
        if ((c1 & 0xC0u) != 0x80u) return false;
        cpOut = (static_cast<uint32_t>(c0 & 0x1Fu) << 6) |
                static_cast<uint32_t>(c1 & 0x3Fu);
        pos += 2u;
        return true;
    }
    if (c0 >= 0xE0u && c0 <= 0xEFu) {
        if (pos + 2u >= n) return false;
        const uint8_t c1 = p[pos + 1u];
        const uint8_t c2 = p[pos + 2u];
        if ((c1 & 0xC0u) != 0x80u || (c2 & 0xC0u) != 0x80u) return false;
        if (c0 == 0xE0u && c1 < 0xA0u) return false; // overlong
        if (c0 == 0xEDu && c1 >= 0xA0u) return false; // UTF-16 surrogate
        cpOut = (static_cast<uint32_t>(c0 & 0x0Fu) << 12) |
                (static_cast<uint32_t>(c1 & 0x3Fu) << 6) |
                static_cast<uint32_t>(c2 & 0x3Fu);
        pos += 3u;
        return true;
    }
    if (c0 >= 0xF0u && c0 <= 0xF4u) {
        if (pos + 3u >= n) return false;
        const uint8_t c1 = p[pos + 1u];
        const uint8_t c2 = p[pos + 2u];
        const uint8_t c3 = p[pos + 3u];
        if ((c1 & 0xC0u) != 0x80u || (c2 & 0xC0u) != 0x80u || (c3 & 0xC0u) != 0x80u) return false;
        if (c0 == 0xF0u && c1 < 0x90u) return false; // overlong
        if (c0 == 0xF4u && c1 > 0x8Fu) return false; // > U+10FFFF
        cpOut = (static_cast<uint32_t>(c0 & 0x07u) << 18) |
                (static_cast<uint32_t>(c1 & 0x3Fu) << 12) |
                (static_cast<uint32_t>(c2 & 0x3Fu) << 6) |
                static_cast<uint32_t>(c3 & 0x3Fu);
        pos += 4u;
        return true;
    }
    return false;
}

bool isForbiddenControlOrNonChar(uint32_t cp) {
    if (cp == 0u) return true;
    if (cp < 0x20u && cp != '\t' && cp != '\n' && cp != '\r') return true;
    if (cp >= 0x7Fu && cp <= 0x9Fu) return true;
    if (cp >= 0xD800u && cp <= 0xDFFFu) return true;
    if (cp >= 0xE000u && cp <= 0xF8FFu) return true; // BMP Private Use Area
    if (cp >= 0xFDD0u && cp <= 0xFDEFu) return true; // noncharacters
    if (cp > 0x10FFFFu || (cp & 0xFFFFu) >= 0xFFFEu) return true;
    return false;
}

bool isRecognizedPrintableCp(uint32_t cp) {
    if (cp == '\t' || cp == '\n' || cp == '\r') return true;
    if (cp >= 0x0020u && cp <= 0x007Eu) return true; // ASCII
    if (cp >= 0x00A0u && cp <= 0x024Fu) return true; // Latin-1 Supp + Latin Ext-A/B (Turkish, etc.)
    if (cp >= 0x0250u && cp <= 0x036Fu) return true; // IPA / Spacing Modifier / Combining marks
    if (cp >= 0x0370u && cp <= 0x06FFu) return true; // Greek, Cyrillic, Armenian, Hebrew, Arabic
    if (cp >= 0x0700u && cp <= 0x10FFu) return true; // Indic, Thai, Georgian, etc.
    if (cp >= 0x1E00u && cp <= 0x27BFu) return true; // Latin Ext Addl, Punctuation, Currency, Symbols
    if (cp >= 0x2E80u && cp <= 0x33FFu) return true; // CJK Radicals, Symbols, Hiragana, Katakana
    if (cp >= 0x3400u && cp <= 0x9FFFu) return true; // CJK Unified Ideographs
    if (cp >= 0xAC00u && cp <= 0xD7AFu) return true; // Hangul Syllables
    if (cp >= 0xF900u && cp <= 0xFAFFu) return true; // CJK Compatibility Ideographs
    if (cp >= 0xFB00u && cp <= 0xFDFFu) return true; // Presentation forms (nonchars excluded earlier)
    if (cp >= 0xFE00u && cp <= 0xFE6Fu) return true; // Variation selectors / Small forms
    if (cp >= 0xFF00u && cp <= 0xFFEFu) return true; // Halfwidth & Fullwidth forms
    if (cp >= 0x10000u && cp <= 0x1FFFFu) return true; // SMP (Emoji, Symbols, Historic)
    if (cp >= 0x20000u && cp <= 0x2FFFFu) return true; // SIP (CJK Ext B-F)
    return false;
}

bool isWordLikeCp(uint32_t cp) {
    if (cp < 0x80u) {
        return std::isalnum(static_cast<unsigned char>(cp)) != 0;
    }
    return isRecognizedPrintableCp(cp) && !(cp >= 0x2000u && cp <= 0x206Fu);
}

bool decodeUtf8Validated(const uint8_t* p, size_t n, std::string& utf8Out, size_t* charCountOut) {
    if (!p || n == 0u) return false;
    size_t pos = 0u;
    size_t totalChars = 0u;
    size_t goodChars = 0u;
    while (pos < n) {
        uint32_t cp = 0u;
        if (!decodeUtf8CodePoint(p, n, pos, cp)) return false;
        if (isForbiddenControlOrNonChar(cp)) return false;
        ++totalChars;
        if (isRecognizedPrintableCp(cp)) ++goodChars;
    }
    if (totalChars == 0u || goodChars * 4u < totalChars * 3u) return false;
    utf8Out.assign(reinterpret_cast<const char*>(p), n);
    if (charCountOut) *charCountOut = totalChars;
    return true;
}

bool decodeUtf16ToUtf8(const uint8_t* p, size_t n, bool bigEndian,
                       std::string& utf8Out, size_t* charCountOut) {
    if (!p || n < 2u || (n & 1u) != 0u) return false;
    std::string decoded;
    decoded.reserve(n);
    size_t totalChars = 0u;
    size_t goodChars = 0u;
    size_t zeroLowHighCp = 0u;

    for (size_t i = 0; i < n; i += 2u) {
        const uint16_t u1 = bigEndian ? rdBe16(p + i) : rdLe16(p + i);
        uint32_t cp = 0u;
        if (u1 >= 0xD800u && u1 <= 0xDBFFu) {
            if (i + 2u >= n) return false; // lone high surrogate
            const uint16_t u2 = bigEndian ? rdBe16(p + i + 2u) : rdLe16(p + i + 2u);
            if (u2 < 0xDC00u || u2 > 0xDFFFu) return false; // invalid low surrogate
            cp = 0x10000u + ((static_cast<uint32_t>(u1 - 0xD800u) << 10) |
                             static_cast<uint32_t>(u2 - 0xDC00u));
            i += 2u;
        } else if (u1 >= 0xDC00u && u1 <= 0xDFFFu) {
            return false; // lone low surrogate
        } else {
            cp = u1;
        }

        if (isForbiddenControlOrNonChar(cp)) return false;
        ++totalChars;
        if (isRecognizedPrintableCp(cp)) ++goodChars;
        if (cp >= 0x2000u && (cp & 0x00FFu) == 0u) ++zeroLowHighCp;
        appendUtf8CodePoint(cp, decoded);
    }

    if (totalChars == 0u || goodChars * 4u < totalChars * 3u) return false;
    // Reject byte-shifted ASCII / wrong-endian UTF-16 artifacts (0xXX00 runs).
    if (totalChars >= 3u && zeroLowHighCp * 2u >= totalChars) return false;

    utf8Out = std::move(decoded);
    if (charCountOut) *charCountOut = totalChars;
    return true;
}

bool decodeSqliteText(const uint8_t* p, size_t n, uint32_t textEncoding,
                      std::string& utf8Out, size_t* charCountOut = nullptr) {
    if (textEncoding == 2u) {
        return decodeUtf16ToUtf8(p, n, false, utf8Out, charCountOut);
    }
    if (textEncoding == 3u) {
        return decodeUtf16ToUtf8(p, n, true, utf8Out, charCountOut);
    }
    return decodeUtf8Validated(p, n, utf8Out, charCountOut);
}

bool isValidTypedstreamUtf8(const uint8_t* p, size_t n) {
    if (!p || n == 0u) return false;
    size_t pos = 0u;
    size_t totalChars = 0u;
    size_t printableChars = 0u;
    while (pos < n) {
        uint32_t cp = 0u;
        if (!decodeUtf8CodePoint(p, n, pos, cp)) return false;
        if (cp == 0u) return false;
        if (cp < 0x20u && cp != '\t' && cp != '\n' && cp != '\r') return false;
        if (cp >= 0x7Fu && cp <= 0x9Fu) return false;
        if ((cp >= 0xFDD0u && cp <= 0xFDEFu) || (cp & 0xFFFFu) >= 0xFFFEu) return false;
        ++totalChars;
        if (isRecognizedPrintableCp(cp) || cp == 0xFFFCu) {
            ++printableChars;
        }
    }
    return totalChars > 0u && printableChars * 4u >= totalChars * 3u;
}

std::string buildRecordSignature(const std::vector<std::string>& fields) {
    std::string sig;
    for (const auto& f : fields) {
        sig += f;
        sig.push_back('|');
    }
    return sig;
}

// SQLite File Format §2.3 Table B-Tree Leaf Cell local payload size.
size_t computeTableLeafLocalPayload(size_t payloadSize, size_t usableSize) {
    const size_t x = usableSize - 35u;
    if (payloadSize <= x) return payloadSize;
    const size_t m = ((usableSize - 12u) * 32u / 255u) - 23u;
    const size_t k = m + ((payloadSize - m) % (usableSize - 4u));
    return (k <= x) ? k : m;
}

struct WalFrameMeta {
    size_t frameIdx = 0;
    uint64_t dataOffset = 0;
    uint32_t pgno = 0;
    uint32_t dbSizeAfterCommit = 0;
    uint32_t txId = 0;
    bool validChecksum = false;
    bool committed = false;
    bool staleSalt = false;
};

struct DbContext {
    std::ifstream* dbFile = nullptr;
    std::ifstream* walFile = nullptr;
    size_t pageSize = 0;
    size_t usableSize = 0;
    uint32_t totalPages = 0;
    uint32_t effectiveMaxPages = 0;
    uint32_t textEncoding = 1u;
    std::set<uint32_t> freelistPages;
    std::set<uint32_t> freelistTrunkPages;
    std::vector<WalFrameMeta> walFrames;
    std::map<uint32_t, uint64_t> latestLiveWalOffset;
    std::map<uint32_t, size_t> latestLiveWalFrameIdx;
};

bool readPageAtOffset(std::ifstream& stream, uint64_t byteOffset, size_t pageSize,
                      std::vector<uint8_t>& buf) {
    if (byteOffset > static_cast<uint64_t>(std::numeric_limits<std::streamoff>::max())) {
        return false;
    }
    buf.resize(pageSize);
    stream.clear();
    stream.seekg(static_cast<std::streamoff>(byteOffset), std::ios::beg);
    if (!stream.good()) return false;
    stream.read(reinterpret_cast<char*>(buf.data()), static_cast<std::streamsize>(pageSize));
    return static_cast<size_t>(stream.gcount()) == pageSize;
}

bool readPageFromContext(const DbContext& ctx, uint32_t pgno, std::vector<uint8_t>& buf,
                         bool preferLiveWal, uint32_t maxWalTxId = 0u) {
    if (pgno < 1u || pgno > ctx.effectiveMaxPages) return false;

    if (maxWalTxId > 0u && ctx.walFile && ctx.walFile->is_open()) {
        // Locate latest valid WAL frame for `pgno` at or before transaction `maxWalTxId`.
        for (size_t i = ctx.walFrames.size(); i > 0u; --i) {
            const auto& f = ctx.walFrames[i - 1u];
            if (f.validChecksum && f.pgno == pgno && f.txId <= maxWalTxId) {
                return readPageAtOffset(*ctx.walFile, f.dataOffset, ctx.pageSize, buf);
            }
        }
    }

    if (preferLiveWal && ctx.walFile && ctx.walFile->is_open()) {
        const auto it = ctx.latestLiveWalOffset.find(pgno);
        if (it != ctx.latestLiveWalOffset.end()) {
            return readPageAtOffset(*ctx.walFile, it->second, ctx.pageSize, buf);
        }
    }

    if (pgno <= ctx.totalPages && ctx.dbFile && ctx.dbFile->is_open()) {
        const uint64_t off = static_cast<uint64_t>(pgno - 1u) * static_cast<uint64_t>(ctx.pageSize);
        return readPageAtOffset(*ctx.dbFile, off, ctx.pageSize, buf);
    }

    return false;
}

// Try to parse a SQLite record header + payload at `buf[0..len)`.
bool tryParseSqliteRecord(const uint8_t* buf, size_t len, uint32_t textEncoding,
                          std::vector<std::string>& fieldsOut,
                          bool exactLen = false,
                          std::vector<std::string>* textFieldsOut = nullptr,
                          size_t* recordByteLenOut = nullptr) {
    if (!buf || len < 4u) return false;
    size_t pos = 0u;
    uint64_t hdrSize = 0u;
    if (!readSqliteVarint(buf, len, pos, hdrSize)) return false;
    if (hdrSize < 2u || hdrSize > len || hdrSize > 2048u) return false;

    std::vector<uint64_t> serialTypes;
    while (pos < hdrSize) {
        uint64_t st = 0u;
        if (!readSqliteVarint(buf, static_cast<size_t>(hdrSize), pos, st)) return false;
        if (st == 10u || st == 11u || st > 600000u) return false;
        serialTypes.push_back(st);
        if (serialTypes.size() > 256u) return false;
    }
    if (pos != hdrSize || serialTypes.empty()) return false;

    size_t bodyPos = static_cast<size_t>(hdrSize);
    std::vector<std::string> fields;
    std::vector<std::string> textFields;
    bool hasText = false;
    for (uint64_t st : serialTypes) {
        const size_t sz = serialTypeSize(st);
        if (sz > len - bodyPos) return false;
        if (st >= 13u && (st & 1u) == 1u) {
            if (sz > 0u) {
                std::string decoded;
                size_t charCount = 0u;
                if (decodeSqliteText(buf + bodyPos, sz, textEncoding, decoded, &charCount) &&
                    charCount >= 3u) {
                    if (textFieldsOut) textFields.push_back(decoded);
                    fields.push_back(std::move(decoded));
                    hasText = true;
                }
            }
        } else if (st >= 1u && st <= 6u) {
            uint64_t uv = (buf[bodyPos] & 0x80u) ? ~uint64_t{0} : uint64_t{0};
            for (size_t k = 0; k < sz; ++k) {
                uv = (uv << 8) | static_cast<uint64_t>(buf[bodyPos + k]);
            }
            fields.push_back(std::to_string(static_cast<int64_t>(uv)));
        }
        bodyPos += sz;
    }
    if (exactLen && bodyPos != len) return false;
    if (!hasText) return false;
    if (recordByteLenOut) *recordByteLenOut = bodyPos;
    if (textFieldsOut) *textFieldsOut = std::move(textFields);
    fieldsOut = std::move(fields);
    return true;
}

// Assemble overflow-page chain per SQLite File Format §2.3.
bool readOverflowChain(const DbContext& ctx, uint32_t firstOverflowPage,
                       size_t remainingBytes, bool preferLiveWal,
                       uint32_t maxWalTxId, bool allowFreelistTrunkRecovery,
                       std::vector<uint8_t>& payloadOut,
                       std::vector<uint32_t>* visitedPagesOut = nullptr) {
    if (remainingBytes == 0u) return true;
    if (firstOverflowPage < 1u || firstOverflowPage > ctx.effectiveMaxPages) return false;
    if (ctx.usableSize <= 4u) return false;

    const size_t ovPayloadPerPage = ctx.usableSize - 4u;
    std::set<uint32_t> visited;
    std::vector<uint8_t> ovPage(ctx.pageSize);
    uint32_t curPage = firstOverflowPage;
    size_t pagesRead = 0u;

    while (remainingBytes > 0u) {
        if (curPage < 1u || curPage > ctx.effectiveMaxPages) return false;
        if (pagesRead >= kMaxOverflowPages) return false;
        if (!visited.insert(curPage).second) return false; // cycle guard
        if (!readPageFromContext(ctx, curPage, ovPage, preferLiveWal, maxWalTxId)) return false;

        if (visitedPagesOut) visitedPagesOut->push_back(curPage);

        uint32_t nextPage = rdBe32(ovPage.data());
        const size_t take = std::min<size_t>(remainingBytes, ovPayloadPerPage);

        if (allowFreelistTrunkRecovery && maxWalTxId == 0u &&
            ctx.freelistTrunkPages.count(curPage) != 0u) {
            // When SQLite deletes an overflow cell on an empty freelist, freePage2()
            // turns overflow page #1 into the freelist trunk page, overwriting
            // bytes [0..7] with (nextTrunk, nLeaf) and [8..8+4*nLeaf-1] with leaf
            // page numbers (where leaf_0 is overflow page #2).
            const uint32_t nLeaf = rdBe32(ovPage.data() + 4u);
            const uint32_t maxLeaves = static_cast<uint32_t>((ctx.usableSize - 8u) / 4u);
            const uint32_t safeLeafCount = std::min<uint32_t>(nLeaf, maxLeaves);
            const size_t clobberedInPayload = std::min<size_t>(
                take, 4u + static_cast<size_t>(safeLeafCount) * 4u);

            size_t textColStartParity = 0u;
            if (ctx.textEncoding == 2u || ctx.textEncoding == 3u) {
                size_t hPos = 0u;
                uint64_t recHdrSize = 0u;
                if (readSqliteVarint(payloadOut.data(), payloadOut.size(), hPos, recHdrSize) &&
                    recHdrSize >= 2u && recHdrSize <= payloadOut.size() && recHdrSize <= 2048u) {
                    size_t bPos = static_cast<size_t>(recHdrSize);
                    while (hPos < recHdrSize) {
                        uint64_t st = 0u;
                        if (!readSqliteVarint(payloadOut.data(), static_cast<size_t>(recHdrSize), hPos, st)) {
                            break;
                        }
                        const size_t colSz = serialTypeSize(st);
                        if (bPos + colSz > payloadOut.size()) {
                            textColStartParity = bPos & 1u;
                            break;
                        }
                        bPos += colSz;
                    }
                }
            }

            const size_t baseOffset = payloadOut.size();
            if (ctx.textEncoding == 2u || ctx.textEncoding == 3u) {
                const bool isBe = (ctx.textEncoding == 3u);
                for (size_t k = 0; k < clobberedInPayload; ++k) {
                    const bool oddInCol = ((baseOffset + k + textColStartParity) & 1u) != 0u;
                    const uint8_t b = (isBe ? (oddInCol ? 0x20u : 0x00u)
                                            : (oddInCol ? 0x00u : 0x20u));
                    payloadOut.push_back(b);
                }
            } else {
                payloadOut.insert(payloadOut.end(), clobberedInPayload, static_cast<uint8_t>(' '));
            }

            if (take > clobberedInPayload) {
                payloadOut.insert(
                    payloadOut.end(),
                    ovPage.begin() + static_cast<std::ptrdiff_t>(4u + clobberedInPayload),
                    ovPage.begin() + static_cast<std::ptrdiff_t>(4u + take));
            }

            remainingBytes -= take;
            if (remainingBytes > 0u) {
                if (safeLeafCount >= 1u) {
                    nextPage = rdBe32(ovPage.data() + 8u);
                } else {
                    return false;
                }
            }
        } else {
            payloadOut.insert(
                payloadOut.end(),
                ovPage.begin() + 4,
                ovPage.begin() + static_cast<std::ptrdiff_t>(4u + take));
            remainingBytes -= take;
        }

        curPage = nextPage;
        ++pagesRead;
    }

    return true;
}

// Parse a complete Table B-Tree Leaf Cell (payloadSize varint + rowid varint + payload
// [+ optional 4-byte firstOverflowPage pointer when payloadSize > U - 35]).
bool tryParseTableLeafCell(const DbContext& ctx, const uint8_t* buf, size_t availLen,
                           bool preferLiveWal, uint32_t maxWalTxId,
                           bool allowFreelistTrunkRecovery,
                           std::vector<std::string>& fieldsOut,
                           std::vector<std::string>* textFieldsOut = nullptr,
                           size_t* cellByteLenOut = nullptr,
                           std::vector<uint32_t>* usedOverflowPagesOut = nullptr) {
    if (!buf || availLen < 4u) return false;
    size_t pos = 0u;
    uint64_t payloadSize64 = 0u;
    uint64_t rowid64 = 0u;
    if (!readSqliteVarint(buf, availLen, pos, payloadSize64)) return false;
    if (!readSqliteVarint(buf, availLen, pos, rowid64)) return false;
    if (payloadSize64 < 4u || payloadSize64 > kMaxOverflowPayloadBytes) return false;

    const size_t payloadSize = static_cast<size_t>(payloadSize64);
    const size_t x = ctx.usableSize - 35u;
    if (payloadSize <= x) {
        if (pos + payloadSize > availLen) return false;
        if (!tryParseSqliteRecord(buf + pos, payloadSize, ctx.textEncoding,
                                  fieldsOut, /*exactLen=*/true, textFieldsOut)) {
            return false;
        }
        if (cellByteLenOut) *cellByteLenOut = pos + payloadSize;
        return true;
    }

    // Overflow cell per SQLite File Format §2.3.
    const size_t localLen = computeTableLeafLocalPayload(payloadSize, ctx.usableSize);
    if (pos + localLen + 4u > availLen) return false;
    const uint32_t firstOverflowPage = rdBe32(buf + pos + localLen);
    if (firstOverflowPage < 1u || firstOverflowPage > ctx.effectiveMaxPages) return false;

    std::vector<uint8_t> assembled;
    assembled.reserve(payloadSize);
    assembled.insert(assembled.end(), buf + pos, buf + pos + localLen);

    std::vector<uint32_t> visitedOv;
    const size_t remaining = payloadSize - localLen;
    if (!readOverflowChain(ctx, firstOverflowPage, remaining, preferLiveWal,
                           maxWalTxId, allowFreelistTrunkRecovery, assembled, &visitedOv)) {
        return false;
    }
    if (assembled.size() != payloadSize) return false;
    if (!tryParseSqliteRecord(assembled.data(), assembled.size(), ctx.textEncoding,
                              fieldsOut, /*exactLen=*/true, textFieldsOut)) {
        return false;
    }
    if (cellByteLenOut) *cellByteLenOut = pos + localLen + 4u;
    if (usedOverflowPagesOut) *usedOverflowPagesOut = std::move(visitedOv);
    return true;
}

// Extract printable text runs (>= 6 characters) according to the DB text encoding (UTF-8 / UTF-16LE / UTF-16BE).
void extractPrintableRuns(const uint8_t* buf, size_t len, uint32_t textEncoding,
                          std::vector<std::string>& out) {
    if (!buf || len < 6u) return;

    if (textEncoding == 1u) {
        size_t i = 0u;
        while (i < len) {
            const size_t start = i;
            size_t charCount = 0u;
            size_t wordCount = 0u;
            while (i < len) {
                size_t nextPos = i;
                uint32_t cp = 0u;
                if (!decodeUtf8CodePoint(buf, len, nextPos, cp) ||
                    isForbiddenControlOrNonChar(cp) ||
                    !isRecognizedPrintableCp(cp) ||
                    cp == '\t' || cp == '\n' || cp == '\r') {
                    break;
                }
                ++charCount;
                if (isWordLikeCp(cp)) ++wordCount;
                i = nextPos;
            }
            const size_t runLen = i - start;
            if (charCount >= 6u && runLen <= 4096u && wordCount >= 4u) {
                out.emplace_back(reinterpret_cast<const char*>(buf + start), runLen);
            }
            if (i == start) ++i;
        }
        return;
    }

    // UTF-16LE (2) or UTF-16BE (3): evaluate both byte parities and keep non-overlapping highest-quality runs.
    const bool bigEndian = (textEncoding == 3u);
    struct RunCandidate {
        size_t byteStart = 0;
        size_t byteEnd = 0;
        size_t score = 0;
        std::string utf8;
    };
    std::vector<RunCandidate> candidates;

    for (size_t parity = 0u; parity <= 1u; ++parity) {
        size_t i = parity;
        while (i + 1u < len) {
            const size_t start = i;
            size_t charCount = 0u;
            size_t wordCount = 0u;
            size_t zeroLowHighCp = 0u;
            size_t commonScriptCount = 0u;
            std::string decoded;

            while (i + 1u < len) {
                const uint16_t u1 = bigEndian ? rdBe16(buf + i) : rdLe16(buf + i);
                uint32_t cp = 0u;
                size_t step = 2u;
                if (u1 >= 0xD800u && u1 <= 0xDBFFu) {
                    if (i + 3u >= len) break;
                    const uint16_t u2 = bigEndian ? rdBe16(buf + i + 2u) : rdLe16(buf + i + 2u);
                    if (u2 < 0xDC00u || u2 > 0xDFFFu) break;
                    cp = 0x10000u + ((static_cast<uint32_t>(u1 - 0xD800u) << 10) |
                                     static_cast<uint32_t>(u2 - 0xDC00u));
                    step = 4u;
                } else if (u1 >= 0xDC00u && u1 <= 0xDFFFu) {
                    break;
                } else {
                    cp = u1;
                }

                if (isForbiddenControlOrNonChar(cp) || !isRecognizedPrintableCp(cp) ||
                    cp == '\t' || cp == '\n' || cp == '\r') {
                    break;
                }

                ++charCount;
                if (isWordLikeCp(cp)) ++wordCount;
                if (cp >= 0x2000u && (cp & 0x00FFu) == 0u) ++zeroLowHighCp;
                if (cp <= 0x024Fu || (cp >= 0x0370u && cp <= 0x06FFu) ||
                    (cp >= 0x3000u && cp <= 0x9FFFu) || (cp >= 0xAC00u && cp <= 0xD7AFu) ||
                    (cp >= 0x1F000u && cp <= 0x1FFFFu)) {
                    ++commonScriptCount;
                }
                appendUtf8CodePoint(cp, decoded);
                i += step;
                if (charCount >= 4096u) break;
            }

            if (charCount >= 6u && wordCount >= 4u &&
                !(charCount >= 3u && zeroLowHighCp * 2u >= charCount) &&
                commonScriptCount * 4u >= charCount * 3u) {
                RunCandidate cand;
                cand.byteStart = start;
                cand.byteEnd = i;
                cand.score = commonScriptCount * 4u + wordCount;
                cand.utf8 = std::move(decoded);
                candidates.push_back(std::move(cand));
            }
            if (i == start) i += 2u;
        }
    }

    std::sort(candidates.begin(), candidates.end(),
              [](const RunCandidate& a, const RunCandidate& b) {
                  if (a.score != b.score) return a.score > b.score;
                  return a.byteStart < b.byteStart;
              });

    std::vector<std::pair<size_t, size_t>> acceptedRanges;
    for (auto& cand : candidates) {
        bool overlaps = false;
        for (const auto& r : acceptedRanges) {
            if (cand.byteStart < r.second && r.first < cand.byteEnd) {
                overlaps = true;
                break;
            }
        }
        if (!overlaps) {
            acceptedRanges.emplace_back(cand.byteStart, cand.byteEnd);
            out.push_back(std::move(cand.utf8));
        }
    }
}

void scanSlackRegion(const DbContext& ctx, const uint8_t* region, size_t len,
                     uint32_t pageNo, uint32_t baseOff, const char* sourceTag,
                     bool preferLiveWal, uint32_t maxWalTxId, bool allowFreelistTrunkRecovery,
                     const std::set<std::string>& liveSignatures,
                     const std::set<std::string>& liveTextFields,
                     std::set<std::string>& seen,
                     std::set<uint32_t>& consumedOverflowPages,
                     std::vector<SqliteCarvedRecord>& out, size_t maxRecords) {
    if (!region || len < 4u || out.size() >= maxRecords) return;

    bool foundStructured = false;
    for (size_t off = 0; off + 4u <= len && out.size() < maxRecords; ++off) {
        std::vector<std::string> fields;
        size_t cellByteLen = 0u;
        std::vector<uint32_t> usedOvPages;

        // 1. Try complete Table B-Tree Leaf Cell (payloadSize + rowid + record [+ overflow chain]).
        if (tryParseTableLeafCell(ctx, region + off, len - off, preferLiveWal, maxWalTxId,
                                  allowFreelistTrunkRecovery, fields, nullptr,
                                  &cellByteLen, &usedOvPages)) {
            const std::string sig = buildRecordSignature(fields);
            if (liveSignatures.count(sig) == 0u && seen.insert(sig).second) {
                SqliteCarvedRecord rec;
                rec.source = sourceTag;
                rec.pageNumber = pageNo;
                rec.offsetInPage = baseOff + static_cast<uint32_t>(off);
                rec.fields = std::move(fields);
                out.push_back(std::move(rec));
                for (uint32_t ovPg : usedOvPages) consumedOverflowPages.insert(ovPg);
            }
            foundStructured = true;
            if (cellByteLen > 1u) off += cellByteLen - 1u;
            continue;
        }

        // 2. Try direct SQLite record header without cell prefix.
        size_t recByteLen = 0u;
        if (tryParseSqliteRecord(region + off, len - off, ctx.textEncoding,
                                 fields, /*exactLen=*/false, nullptr, &recByteLen)) {
            const std::string sig = buildRecordSignature(fields);
            if (liveSignatures.count(sig) == 0u && seen.insert(sig).second) {
                SqliteCarvedRecord rec;
                rec.source = sourceTag;
                rec.pageNumber = pageNo;
                rec.offsetInPage = baseOff + static_cast<uint32_t>(off);
                rec.fields = std::move(fields);
                out.push_back(std::move(rec));
            }
            foundStructured = true;
            off += (recByteLen > 1u) ? (recByteLen - 1u) : 3u;
        }
    }

    if (!foundStructured && out.size() < maxRecords) {
        std::vector<std::string> runs;
        extractPrintableRuns(region, len, ctx.textEncoding, runs);
        for (auto& r : runs) {
            if (out.size() >= maxRecords) break;
            if (liveTextFields.count(r) != 0u) continue;
            const std::string runSig = r + "|";
            if (liveSignatures.count(runSig) != 0u) continue;
            if (seen.insert(runSig).second) {
                SqliteCarvedRecord rec;
                rec.source = sourceTag;
                rec.pageNumber = pageNo;
                rec.offsetInPage = baseOff;
                rec.fields.push_back(std::move(r));
                out.push_back(std::move(rec));
            }
        }
    }
}

// Reconstruct a single deleted cell inside a freeblock whose first 4 bytes were
// overwritten by SQLite's [nextFreeblock, freeblockSize] header (handles both
// overflow cells with intact trailing firstOverflowPage and inline cells).
bool tryRecoverFreeblockCell(const DbContext& ctx, const uint8_t* page,
                             uint16_t fb, uint16_t fbSize, uint32_t pageNo,
                             const char* sourceTag, bool preferLiveWal,
                             uint32_t maxWalTxId, bool allowFreelistTrunkRecovery,
                             const std::set<std::string>& liveSignatures,
                             std::set<std::string>& seen,
                             std::set<uint32_t>& consumedOverflowPages,
                             std::vector<SqliteCarvedRecord>& out) {
    if (fbSize < 6u || static_cast<size_t>(fb) + fbSize > ctx.usableSize) return false;
    const size_t x = ctx.usableSize - 35u;
    const size_t m = ((ctx.usableSize - 12u) * 32u / 255u) - 23u;

    auto emitIfDeleted = [&](std::vector<std::string>&& fields,
                             const std::vector<uint32_t>& ovPages) -> bool {
        const std::string sig = buildRecordSignature(fields);
        if (liveSignatures.count(sig) == 0u && seen.insert(sig).second) {
            SqliteCarvedRecord rec;
            rec.source = sourceTag;
            rec.pageNumber = pageNo;
            rec.offsetInPage = fb;
            rec.fields = std::move(fields);
            out.push_back(std::move(rec));
            for (uint32_t ovPg : ovPages) consumedOverflowPages.insert(ovPg);
        }
        return true;
    };

    // --- Subcase A: Overflow cell inside freeblock ---
    // Minimum overflow cell size: 2B payloadSize + 1B rowid + M local + 4B overflowPtr = M + 7.
    if (fbSize >= m + 7u) {
        const uint32_t firstOverflowPage = rdBe32(page + fb + fbSize - 4u);
        if (firstOverflowPage >= 2u && firstOverflowPage <= ctx.effectiveMaxPages) {
            // A1: payloadSize + rowid = 3 bytes -> hdrSize (1B) was overwritten at fb+3,
            // serialTypes start intact at fb+4, localLen = fbSize - 7.
            const size_t expectedLocal3 = static_cast<size_t>(fbSize) - 7u;
            if (expectedLocal3 >= m && expectedLocal3 <= x) {
                const size_t maxH = std::min<size_t>(64u, expectedLocal3);
                for (size_t h = 2u; h <= maxH; ++h) {
                    size_t pos = static_cast<size_t>(fb) + 4u;
                    const size_t endHdr = static_cast<size_t>(fb) + 3u + h;
                    if (endHdr > static_cast<size_t>(fb) + fbSize - 4u) break;
                    size_t sumBody = 0u;
                    size_t colCount = 0u;
                    bool ok = true;
                    while (pos < endHdr) {
                        uint64_t st = 0u;
                        if (!readSqliteVarint(page, endHdr, pos, st) ||
                            st == 10u || st == 11u || st > 600000u || ++colCount > 256u) {
                            ok = false;
                            break;
                        }
                        sumBody += serialTypeSize(st);
                        if (sumBody > kMaxOverflowPayloadBytes) { ok = false; break; }
                    }
                    if (!ok || pos != endHdr || colCount == 0u) continue;
                    const size_t totalPayload = h + sumBody;
                    if (totalPayload <= x || totalPayload > kMaxOverflowPayloadBytes) continue;
                    if (computeTableLeafLocalPayload(totalPayload, ctx.usableSize) != expectedLocal3) {
                        continue;
                    }

                    std::vector<uint8_t> assembled;
                    assembled.reserve(totalPayload);
                    assembled.push_back(static_cast<uint8_t>(h));
                    assembled.insert(assembled.end(),
                                     page + fb + 4u,
                                     page + fb + fbSize - 4u);
                    std::vector<uint32_t> visitedOv;
                    const size_t remaining = totalPayload - expectedLocal3;
                    if (!readOverflowChain(ctx, firstOverflowPage, remaining, preferLiveWal,
                                           maxWalTxId, allowFreelistTrunkRecovery,
                                           assembled, &visitedOv)) {
                        continue;
                    }
                    std::vector<std::string> fields;
                    if (assembled.size() == totalPayload &&
                        tryParseSqliteRecord(assembled.data(), assembled.size(),
                                             ctx.textEncoding, fields, /*exactLen=*/true)) {
                        return emitIfDeleted(std::move(fields), visitedOv);
                    }
                }
            }

            // A2: payloadSize + rowid >= 4 bytes -> hdrSize is intact at fb+k (k >= 4).
            const size_t maxK = std::min<size_t>(16u, static_cast<size_t>(fbSize) - 8u);
            for (size_t k = 4u; k <= maxK; ++k) {
                const size_t expectedLocal = static_cast<size_t>(fbSize) - k - 4u;
                if (expectedLocal < m || expectedLocal > x) continue;
                size_t pos = static_cast<size_t>(fb) + k;
                const size_t localEnd = static_cast<size_t>(fb) + fbSize - 4u;
                uint64_t hdrSize = 0u;
                if (!readSqliteVarint(page, localEnd, pos, hdrSize) ||
                    hdrSize < 2u || hdrSize > expectedLocal || hdrSize > 2048u) {
                    continue;
                }
                const size_t endHdr = static_cast<size_t>(fb) + k + static_cast<size_t>(hdrSize);
                size_t sumBody = 0u;
                size_t colCount = 0u;
                bool ok = true;
                while (pos < endHdr) {
                    uint64_t st = 0u;
                    if (!readSqliteVarint(page, endHdr, pos, st) ||
                        st == 10u || st == 11u || st > 600000u || ++colCount > 256u) {
                        ok = false;
                        break;
                    }
                    sumBody += serialTypeSize(st);
                    if (sumBody > kMaxOverflowPayloadBytes) { ok = false; break; }
                }
                if (!ok || pos != endHdr || colCount == 0u) continue;
                const size_t totalPayload = static_cast<size_t>(hdrSize) + sumBody;
                if (totalPayload <= x || totalPayload > kMaxOverflowPayloadBytes) continue;
                if (computeTableLeafLocalPayload(totalPayload, ctx.usableSize) != expectedLocal) {
                    continue;
                }

                std::vector<uint8_t> assembled;
                assembled.reserve(totalPayload);
                assembled.insert(assembled.end(), page + fb + k, page + localEnd);
                std::vector<uint32_t> visitedOv;
                const size_t remaining = totalPayload - expectedLocal;
                if (!readOverflowChain(ctx, firstOverflowPage, remaining, preferLiveWal,
                                       maxWalTxId, allowFreelistTrunkRecovery,
                                       assembled, &visitedOv)) {
                    continue;
                }
                std::vector<std::string> fields;
                if (assembled.size() == totalPayload &&
                    tryParseSqliteRecord(assembled.data(), assembled.size(),
                                         ctx.textEncoding, fields, /*exactLen=*/true)) {
                    return emitIfDeleted(std::move(fields), visitedOv);
                }
            }
        }
    }

    // --- Subcase B: Inline (non-overflow) cell inside freeblock ---
    // B1: payloadSize (1B, <128) + rowid (1B, <128) = 2 bytes; hdrSize at fb+2, st[0] at fb+3.
    if (fbSize >= 6u && static_cast<size_t>(fbSize) - 2u < 128u &&
        static_cast<size_t>(fbSize) - 2u <= x) {
        const size_t payloadSize = static_cast<size_t>(fbSize) - 2u;
        static constexpr uint8_t kCandidateSt0[] = { 0u, 8u, 9u, 1u, 2u, 3u, 4u };
        const size_t maxH = std::min<size_t>(64u, payloadSize);
        for (uint8_t st0 : kCandidateSt0) {
            const size_t st0Size = serialTypeSize(st0);
            for (size_t h = 3u; h <= maxH; ++h) {
                size_t pos = static_cast<size_t>(fb) + 4u;
                const size_t endHdr = static_cast<size_t>(fb) + 2u + h;
                if (endHdr > static_cast<size_t>(fb) + fbSize) break;
                size_t sumRest = 0u;
                size_t colCount = 0u;
                bool ok = true;
                while (pos < endHdr) {
                    uint64_t st = 0u;
                    if (!readSqliteVarint(page, endHdr, pos, st) ||
                        st == 10u || st == 11u || st > 600000u || ++colCount > 256u) {
                        ok = false;
                        break;
                    }
                    sumRest += serialTypeSize(st);
                    if (sumRest > payloadSize) { ok = false; break; }
                }
                if (!ok || pos != endHdr || colCount == 0u) continue;
                if (h + st0Size + sumRest != payloadSize) continue;

                std::vector<uint8_t> rec;
                rec.reserve(payloadSize);
                rec.push_back(static_cast<uint8_t>(h));
                rec.push_back(st0);
                rec.insert(rec.end(), page + fb + 4u, page + fb + fbSize);
                std::vector<std::string> fields;
                if (tryParseSqliteRecord(rec.data(), rec.size(), ctx.textEncoding,
                                         fields, /*exactLen=*/true)) {
                    return emitIfDeleted(std::move(fields), {});
                }
            }
        }
    }

    // B2: payloadSize + rowid = 3 bytes; hdrSize (1B) at fb+3, serialTypes start at fb+4.
    if (fbSize >= 7u && static_cast<size_t>(fbSize) - 3u <= x) {
        const size_t payloadSize = static_cast<size_t>(fbSize) - 3u;
        const size_t maxH = std::min<size_t>(64u, payloadSize);
        for (size_t h = 2u; h <= maxH; ++h) {
            size_t pos = static_cast<size_t>(fb) + 4u;
            const size_t endHdr = static_cast<size_t>(fb) + 3u + h;
            if (endHdr > static_cast<size_t>(fb) + fbSize) break;
            size_t sumBody = 0u;
            size_t colCount = 0u;
            bool ok = true;
            while (pos < endHdr) {
                uint64_t st = 0u;
                if (!readSqliteVarint(page, endHdr, pos, st) ||
                    st == 10u || st == 11u || st > 600000u || ++colCount > 256u) {
                    ok = false;
                    break;
                }
                sumBody += serialTypeSize(st);
                if (sumBody > payloadSize) { ok = false; break; }
            }
            if (!ok || pos != endHdr || colCount == 0u) continue;
            if (h + sumBody != payloadSize) continue;

            std::vector<uint8_t> rec;
            rec.reserve(payloadSize);
            rec.push_back(static_cast<uint8_t>(h));
            rec.insert(rec.end(), page + fb + 4u, page + fb + fbSize);
            std::vector<std::string> fields;
            if (tryParseSqliteRecord(rec.data(), rec.size(), ctx.textEncoding,
                                     fields, /*exactLen=*/true)) {
                return emitIfDeleted(std::move(fields), {});
            }
        }
    }

    return false;
}

// Collect canonical record signatures for EVERY live cell referenced by a Table
// B-Tree Leaf Page's cell-pointer array so live rows are NEVER reported as deleted.
void collectLiveLeafCellSignatures(const DbContext& ctx, const uint8_t* page,
                                   uint32_t pageNo,
                                   std::set<std::string>& liveSignatures,
                                   std::set<std::string>& liveTextFields) {
    const size_t hdrOff = (pageNo == 1u) ? 100u : 0u;
    if (hdrOff + 8u > ctx.usableSize) return;
    if (page[hdrOff] != 0x0Du) return; // Table B-Tree Leaf Page

    const uint16_t cellCount = rdBe16(page + hdrOff + 3u);
    const size_t ptrStart = hdrOff + 8u;
    const size_t ptrEnd = ptrStart + static_cast<size_t>(cellCount) * 2u;
    if (ptrEnd > ctx.usableSize) return;

    for (uint16_t i = 0; i < cellCount; ++i) {
        const uint16_t cellOff = rdBe16(page + ptrStart + static_cast<size_t>(i) * 2u);
        if (cellOff < ptrEnd || cellOff >= ctx.usableSize) continue;

        std::vector<std::string> fields;
        std::vector<std::string> textFields;
        if (tryParseTableLeafCell(ctx, page + cellOff, ctx.usableSize - cellOff,
                                  /*preferLiveWal=*/true, /*maxWalTxId=*/0u,
                                  /*allowFreelistTrunkRecovery=*/false,
                                  fields, &textFields)) {
            liveSignatures.insert(buildRecordSignature(fields));
            for (const auto& tf : textFields) {
                liveTextFields.insert(tf);
            }
        }
    }
}

// Scan ONLY freeblocks and unallocated slack on a Table B-Tree Leaf Page (never live cells!).
void scanLeafTablePageSlack(const DbContext& ctx, const uint8_t* page, uint32_t pageNo,
                            const char* tagPrefix, bool preferLiveWal,
                            uint32_t maxWalTxId, bool allowFreelistTrunkRecovery,
                            const std::set<std::string>& liveSignatures,
                            const std::set<std::string>& liveTextFields,
                            std::set<std::string>& seen,
                            std::set<uint32_t>& consumedOverflowPages,
                            std::vector<SqliteCarvedRecord>& out, size_t maxRecords) {
    const size_t hdrOff = (pageNo == 1u) ? 100u : 0u;
    if (hdrOff + 8u > ctx.usableSize) return;
    if (page[hdrOff] != 0x0Du) return; // Table B-Tree Leaf Page

    const uint16_t firstFreeblock = rdBe16(page + hdrOff + 1u);
    const uint16_t cellCount = rdBe16(page + hdrOff + 3u);
    size_t cellContentStart = rdBe16(page + hdrOff + 5u);
    if (cellContentStart == 0u) cellContentStart = 65536u;
    if (cellContentStart > ctx.usableSize) cellContentStart = ctx.usableSize;

    // 1. Walk freeblock chain (explicitly deleted cells inside active leaf pages).
    uint16_t fb = firstFreeblock;
    int guard = 0;
    while (fb != 0u && static_cast<size_t>(fb) + 4u <= ctx.usableSize &&
           guard++ < 2048 && out.size() < maxRecords) {
        const uint16_t nextFb = rdBe16(page + fb);
        const uint16_t fbSize = rdBe16(page + fb + 2u);
        if (fbSize >= 6u && static_cast<size_t>(fb) + fbSize <= ctx.usableSize) {
            const char* tag = tagPrefix ? tagPrefix : "freeblock";
            const bool recovered = tryRecoverFreeblockCell(
                ctx, page, fb, fbSize, pageNo, tag, preferLiveWal, maxWalTxId,
                allowFreelistTrunkRecovery, liveSignatures, seen,
                consumedOverflowPages, out);
            if (!recovered && out.size() < maxRecords) {
                scanSlackRegion(ctx, page + fb + 4u, fbSize - 4u, pageNo, fb + 4u, tag,
                                preferLiveWal, maxWalTxId, allowFreelistTrunkRecovery,
                                liveSignatures, liveTextFields, seen,
                                consumedOverflowPages, out, maxRecords);
            }
        }
        if (nextFb <= fb) break;
        fb = nextFb;
    }

    // 2. Scan unallocated space between cell-pointer array and cell content area.
    const size_t ptrEnd = hdrOff + 8u + static_cast<size_t>(cellCount) * 2u;
    if (ptrEnd < cellContentStart && cellContentStart <= ctx.usableSize) {
        const size_t unallocLen = cellContentStart - ptrEnd;
        bool nonZero = false;
        for (size_t i = 0; i < unallocLen; ++i) {
            if (page[ptrEnd + i] != 0u) {
                nonZero = true;
                break;
            }
        }
        if (nonZero) {
            scanSlackRegion(ctx, page + ptrEnd, unallocLen, pageNo,
                            static_cast<uint32_t>(ptrEnd),
                            tagPrefix ? tagPrefix : "unallocated",
                            preferLiveWal, maxWalTxId, allowFreelistTrunkRecovery,
                            liveSignatures, liveTextFields, seen,
                            consumedOverflowPages, out, maxRecords);
        }
    }
}

// Scan cells + slack of a historical / superseded Table B-Tree Leaf Page against
// `liveSignatures`, emitting ONLY cells that are no longer live.
void scanHistoricalLeafPage(const DbContext& ctx, const uint8_t* page, uint32_t pageNo,
                            const char* sourceTag, bool preferLiveWal,
                            uint32_t maxWalTxId, bool allowFreelistTrunkRecovery,
                            const std::set<std::string>& liveSignatures,
                            const std::set<std::string>& liveTextFields,
                            std::set<std::string>& seen,
                            std::set<uint32_t>& consumedOverflowPages,
                            std::vector<SqliteCarvedRecord>& out, size_t maxRecords) {
    const size_t hdrOff = (pageNo == 1u) ? 100u : 0u;
    if (hdrOff + 8u > ctx.usableSize) return;
    if (page[hdrOff] != 0x0Du) return;

    const uint16_t cellCount = rdBe16(page + hdrOff + 3u);
    const size_t ptrStart = hdrOff + 8u;
    const size_t ptrEnd = ptrStart + static_cast<size_t>(cellCount) * 2u;
    if (ptrEnd <= ctx.usableSize) {
        for (uint16_t i = 0; i < cellCount && out.size() < maxRecords; ++i) {
            const uint16_t cellOff = rdBe16(page + ptrStart + static_cast<size_t>(i) * 2u);
            if (cellOff < ptrEnd || cellOff >= ctx.usableSize) continue;

            std::vector<std::string> fields;
            std::vector<uint32_t> usedOvPages;
            if (tryParseTableLeafCell(ctx, page + cellOff, ctx.usableSize - cellOff,
                                      preferLiveWal, maxWalTxId, allowFreelistTrunkRecovery,
                                      fields, nullptr, nullptr, &usedOvPages)) {
                const std::string sig = buildRecordSignature(fields);
                if (liveSignatures.count(sig) == 0u && seen.insert(sig).second) {
                    SqliteCarvedRecord rec;
                    rec.source = sourceTag;
                    rec.pageNumber = pageNo;
                    rec.offsetInPage = cellOff;
                    rec.fields = std::move(fields);
                    out.push_back(std::move(rec));
                    for (uint32_t ovPg : usedOvPages) consumedOverflowPages.insert(ovPg);
                }
            }
        }
    }

    if (out.size() < maxRecords) {
        scanLeafTablePageSlack(ctx, page, pageNo, sourceTag, preferLiveWal, maxWalTxId,
                               allowFreelistTrunkRecovery, liveSignatures, liveTextFields,
                               seen, consumedOverflowPages, out, maxRecords);
    }
}

bool isValidLeafTablePageHeader(const uint8_t* page, size_t usableSize, uint32_t pageNo) {
    const size_t hdrOff = (pageNo == 1u) ? 100u : 0u;
    if (hdrOff + 8u > usableSize) return false;
    if (page[hdrOff] != 0x0Du) return false;
    const uint16_t firstFb = rdBe16(page + hdrOff + 1u);
    const uint16_t cellCount = rdBe16(page + hdrOff + 3u);
    size_t cellContentStart = rdBe16(page + hdrOff + 5u);
    if (cellContentStart == 0u) cellContentStart = 65536u;
    if (cellContentStart > usableSize) return false;
    const size_t ptrEnd = hdrOff + 8u + static_cast<size_t>(cellCount) * 2u;
    if (ptrEnd > cellContentStart) return false;
    if (firstFb != 0u &&
        (firstFb < cellContentStart || static_cast<size_t>(firstFb) + 4u > usableSize)) {
        return false;
    }
    for (uint16_t i = 0; i < cellCount; ++i) {
        const uint16_t ptr = rdBe16(page + hdrOff + 8u + static_cast<size_t>(i) * 2u);
        if (ptr < cellContentStart || ptr >= usableSize) return false;
    }
    return true;
}

std::string jsonEscape(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 8u);
    for (unsigned char c : s) {
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20u) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\u%04x", c);
                out += buf;
            } else {
                out.push_back(static_cast<char>(c));
            }
            break;
        }
    }
    return out;
}

bool asciiIEquals(const std::string& a, const char* b) {
    if (!b) return false;
    const size_t blen = std::strlen(b);
    if (a.size() != blen) return false;
    for (size_t i = 0; i < blen; ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

bool tableExists(sqlite3* db, const char* name) {
    sqlite3_stmt* st = nullptr;
    const char* sql = "SELECT 1 FROM sqlite_master WHERE type='table' AND name=? LIMIT 1;";
    if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) != SQLITE_OK) return false;
    sqlite3_bind_text(st, 1, name, -1, SQLITE_TRANSIENT);
    const bool found = (sqlite3_step(st) == SQLITE_ROW);
    sqlite3_finalize(st);
    return found;
}

std::string colStr(sqlite3_stmt* st, int col) {
    const unsigned char* t = sqlite3_column_text(st, col);
    return t ? reinterpret_cast<const char*>(t) : std::string();
}

bool columnExists(sqlite3* db, const char* tableName, const char* colName) {
    if (!db || !tableName || !colName) return false;
    sqlite3_stmt* st = nullptr;
    const std::string sql = std::string("PRAGMA table_info(") + tableName + ");";
    if (sqlite3_prepare_v2(db, sql.c_str(), -1, &st, nullptr) != SQLITE_OK) return false;
    bool found = false;
    while (sqlite3_step(st) == SQLITE_ROW) {
        if (asciiIEquals(colStr(st, 1), colName)) {
            found = true;
            break;
        }
    }
    sqlite3_finalize(st);
    return found;
}

} // namespace

std::string extractAppleTypedstreamText(const uint8_t* blob, size_t len) {
    if (!blob || len < 20u) return {};

    static constexpr char kStreamTyped[] = "streamtyped";
    static constexpr size_t kStreamTypedLen = 11u;
    const size_t hdrSearchEnd = std::min<size_t>(len, 32u);
    const uint8_t* stIt = std::search(
        blob, blob + hdrSearchEnd,
        reinterpret_cast<const uint8_t*>(kStreamTyped),
        reinterpret_cast<const uint8_t*>(kStreamTyped) + kStreamTypedLen);
    if (stIt == blob + hdrSearchEnd) return {};

    static constexpr char kNsString[] = "NSString";
    static constexpr size_t kNsStringLen = 8u;
    const uint8_t* searchStart = stIt + kStreamTypedLen;

    while (searchStart < blob + len) {
        const uint8_t* nsIt = std::search(
            searchStart, blob + len,
            reinterpret_cast<const uint8_t*>(kNsString),
            reinterpret_cast<const uint8_t*>(kNsString) + kNsStringLen);
        if (nsIt == blob + len) break;

        const size_t afterNs = static_cast<size_t>((nsIt - blob) + kNsStringLen);
        const size_t windowEnd = std::min<size_t>(len, afterNs + 64u);

        for (size_t plusPos = afterNs; plusPos < windowEnd; ++plusPos) {
            if (blob[plusPos] != 0x2Bu) continue; // '+' length-prefixed string marker
            size_t p = plusPos + 1u;
            if (p >= len) break;

            const uint8_t tag = blob[p++];
            size_t strLen = 0u;
            if (tag < 0x80u) {
                strLen = tag;
            } else if (tag == 0x81u) {
                if (p + 2u > len) continue;
                strLen = rdLe16(blob + p);
                p += 2u;
            } else if (tag == 0x82u) {
                if (p + 4u > len) continue;
                const uint32_t v = rdLe32(blob + p);
                p += 4u;
                if (v == 0u || v > len - p || v > 1024u * 1024u) continue;
                strLen = static_cast<size_t>(v);
            } else if (tag == 0x83u) {
                bool parsed = false;
                if (p + 4u <= len) {
                    const uint32_t v4 = rdLe32(blob + p);
                    if (v4 > 0u && v4 <= len - (p + 4u) && v4 <= 1024u * 1024u) {
                        strLen = static_cast<size_t>(v4);
                        p += 4u;
                        parsed = true;
                    }
                }
                if (!parsed && p + 3u <= len) {
                    const uint32_t v3 = static_cast<uint32_t>(blob[p]) |
                                        (static_cast<uint32_t>(blob[p + 1u]) << 8) |
                                        (static_cast<uint32_t>(blob[p + 2u]) << 16);
                    if (v3 > 0u && v3 <= len - (p + 3u) && v3 <= 1024u * 1024u) {
                        strLen = static_cast<size_t>(v3);
                        p += 3u;
                        parsed = true;
                    }
                }
                if (!parsed) continue;
            } else {
                continue;
            }

            if (strLen == 0u || strLen > len - p) continue;
            if (isValidTypedstreamUtf8(blob + p, strLen)) {
                return std::string(reinterpret_cast<const char*>(blob + p), strLen);
            }
        }

        searchStart = nsIt + kNsStringLen;
    }

    return {};
}

std::vector<SqliteCarvedRecord> carveSqliteDeletedRecords(const std::string& dbPath,
                                                          size_t maxRecords) {
    std::vector<SqliteCarvedRecord> out;
    if (maxRecords == 0u) return out;

    std::ifstream f(utf8Path(dbPath), std::ios::binary);
    if (!f.is_open()) return out;

    uint8_t hdr[100]{};
    f.read(reinterpret_cast<char*>(hdr), sizeof(hdr));
    if (f.gcount() < 100 || std::memcmp(hdr, "SQLite format 3\0", 16) != 0) return out;

    size_t pageSize = rdBe16(hdr + 16u);
    if (pageSize == 1u) pageSize = 65536u;
    if (pageSize < 512u || pageSize > 65536u || (pageSize & (pageSize - 1u)) != 0u) return out;

    // SQLite File Format §1.3.4: reserved space per page -> usable page size U >= 480.
    const size_t reservedSpace = hdr[20];
    if (reservedSpace >= pageSize || (pageSize - reservedSpace) < 480u) return out;
    const size_t usableSize = pageSize - reservedSpace;

    // SQLite File Format §1.3.10: database text encoding (1=UTF-8, 2=UTF-16LE, 3=UTF-16BE).
    uint32_t textEncoding = rdBe32(hdr + 56u);
    if (textEncoding != 1u && textEncoding != 2u && textEncoding != 3u) {
        textEncoding = 1u;
    }

    f.seekg(0, std::ios::end);
    const std::streamoff endPos = f.tellg();
    if (endPos < 0) return out;
    const uint64_t fileSize = static_cast<uint64_t>(endPos);
    const uint32_t totalPages = static_cast<uint32_t>(
        std::min<uint64_t>(fileSize / static_cast<uint64_t>(pageSize),
                           static_cast<uint64_t>(kMaxSqlitePages)));
    if (totalPages == 0u) return out;

    DbContext ctx;
    ctx.dbFile = &f;
    ctx.pageSize = pageSize;
    ctx.usableSize = usableSize;
    ctx.totalPages = totalPages;
    ctx.effectiveMaxPages = totalPages;
    ctx.textEncoding = textEncoding;

    // --- Pass 1: Parse companion Write-Ahead Log ("<dbPath>-wal") with checksum & salt verification ---
    const std::string walPath = dbPath + "-wal";
    std::ifstream wf(utf8Path(walPath), std::ios::binary);
    bool hasCommittedWalTx = false;
    uint32_t committedDbSize = totalPages;

    if (wf.is_open()) {
        uint8_t whdr[32]{};
        wf.read(reinterpret_cast<char*>(whdr), sizeof(whdr));
        const uint32_t wmagic = rdBe32(whdr);
        const uint32_t wPageSize = rdBe32(whdr + 8u);
        const bool magicOk = (wmagic == 0x377F0682u || wmagic == 0x377F0683u);
        if (wf.gcount() == 32 && magicOk && wPageSize == pageSize) {
            const bool bigEndianCksum = (wmagic == 0x377F0683u);
            uint32_t runningS[2] = { 0u, 0u };
            walChecksumBytes(whdr, 24u, bigEndianCksum, runningS);
            const uint32_t hdrCksum0 = rdBe32(whdr + 24u);
            const uint32_t hdrCksum1 = rdBe32(whdr + 28u);

            if (runningS[0] == hdrCksum0 && runningS[1] == hdrCksum1) {
                ctx.walFile = &wf;
                const uint32_t hdrSalt1 = rdBe32(whdr + 16u);
                const uint32_t hdrSalt2 = rdBe32(whdr + 20u);

                std::vector<uint8_t> wpage(pageSize);
                uint8_t fhdr[24]{};
                std::vector<size_t> pendingTxFrameIndices;
                uint32_t currentTxId = 1u;
                bool chainIntact = true;
                bool sawCorruptMatchingSalt = false;
                uint64_t frameOffset = 32u;

                while (true) {
                    wf.read(reinterpret_cast<char*>(fhdr), sizeof(fhdr));
                    if (wf.gcount() != 24) break;
                    const uint64_t pageDataOffset = frameOffset + 24u;
                    wf.read(reinterpret_cast<char*>(wpage.data()),
                            static_cast<std::streamsize>(pageSize));
                    if (static_cast<size_t>(wf.gcount()) != pageSize) break;
                    frameOffset += 24u + static_cast<uint64_t>(pageSize);

                    const uint32_t pgno = rdBe32(fhdr);
                    const uint32_t dbSizeAfterCommit = rdBe32(fhdr + 4u);
                    const uint32_t frameSalt1 = rdBe32(fhdr + 8u);
                    const uint32_t frameSalt2 = rdBe32(fhdr + 12u);
                    const uint32_t storedS0 = rdBe32(fhdr + 16u);
                    const uint32_t storedS1 = rdBe32(fhdr + 20u);
                    const bool saltMatch = (frameSalt1 == hdrSalt1 && frameSalt2 == hdrSalt2);

                    if (chainIntact && saltMatch) {
                        uint32_t candS[2] = { runningS[0], runningS[1] };
                        walChecksumBytes(fhdr, 8u, bigEndianCksum, candS);
                        walChecksumBytes(wpage.data(), pageSize, bigEndianCksum, candS);
                        if (pgno >= 1u && pgno <= kMaxSqlitePages &&
                            candS[0] == storedS0 && candS[1] == storedS1) {
                            runningS[0] = candS[0];
                            runningS[1] = candS[1];

                            WalFrameMeta meta;
                            meta.frameIdx = ctx.walFrames.size();
                            meta.dataOffset = pageDataOffset;
                            meta.pgno = pgno;
                            meta.dbSizeAfterCommit = dbSizeAfterCommit;
                            meta.txId = currentTxId;
                            meta.validChecksum = true;
                            meta.committed = false;
                            meta.staleSalt = false;
                            ctx.walFrames.push_back(meta);
                            pendingTxFrameIndices.push_back(meta.frameIdx);

                            ctx.effectiveMaxPages = std::max<uint32_t>(
                                ctx.effectiveMaxPages,
                                std::max<uint32_t>(pgno, std::min<uint32_t>(dbSizeAfterCommit, kMaxSqlitePages)));

                            if (dbSizeAfterCommit > 0u && dbSizeAfterCommit <= kMaxSqlitePages) {
                                for (size_t idx : pendingTxFrameIndices) {
                                    ctx.walFrames[idx].committed = true;
                                    const uint32_t fPgno = ctx.walFrames[idx].pgno;
                                    ctx.latestLiveWalFrameIdx[fPgno] = idx;
                                    ctx.latestLiveWalOffset[fPgno] = ctx.walFrames[idx].dataOffset;
                                }
                                pendingTxFrameIndices.clear();
                                hasCommittedWalTx = true;
                                committedDbSize = dbSizeAfterCommit;
                                ++currentTxId;
                            }
                        } else {
                            // Corrupt frame with matching salt: stop active WAL chain and reject.
                            chainIntact = false;
                            sawCorruptMatchingSalt = true;
                        }
                    } else if (!saltMatch) {
                        // SQLite stops active WAL replay at the first salt mismatch.
                        chainIntact = false;
                        // Stale-salt pre-checkpoint historical WAL frame with valid 0x0D leaf header.
                        if (!sawCorruptMatchingSalt &&
                            pgno >= 1u && pgno <= ctx.effectiveMaxPages &&
                            (frameSalt1 != 0u || frameSalt2 != 0u) &&
                            isValidLeafTablePageHeader(wpage.data(), usableSize, pgno)) {
                            WalFrameMeta meta;
                            meta.frameIdx = ctx.walFrames.size();
                            meta.dataOffset = pageDataOffset;
                            meta.pgno = pgno;
                            meta.dbSizeAfterCommit = dbSizeAfterCommit;
                            meta.txId = 0u;
                            meta.validChecksum = false;
                            meta.committed = false;
                            meta.staleSalt = true;
                            ctx.walFrames.push_back(meta);
                        }
                    }
                    // else: (!chainIntact && saltMatch) -> post-corruption matching-salt frame, rejected.
                }
            }
        }
    }

    // Refresh header fields from committed WAL Page 1 if Page 1 was updated in WAL.
    uint32_t firstFreelistTrunk = rdBe32(hdr + 32u);
    uint32_t freelistCount = rdBe32(hdr + 36u);
    std::vector<uint8_t> pageBuf(pageSize);
    if (ctx.latestLiveWalOffset.count(1u) != 0u &&
        readPageFromContext(ctx, 1u, pageBuf, /*preferLiveWal=*/true)) {
        if (std::memcmp(pageBuf.data(), "SQLite format 3\0", 16) == 0) {
            const uint32_t walEnc = rdBe32(pageBuf.data() + 56u);
            if (walEnc == 1u || walEnc == 2u || walEnc == 3u) ctx.textEncoding = walEnc;
            firstFreelistTrunk = rdBe32(pageBuf.data() + 32u);
            freelistCount = rdBe32(pageBuf.data() + 36u);
        }
    }

    const uint32_t liveTotalPages = hasCommittedWalTx ? committedDbSize : totalPages;

    // --- Pass 2: Walk freelist trunk & leaf pages (using live WAL overlay when active) ---
    if (firstFreelistTrunk >= 1u && firstFreelistTrunk <= ctx.effectiveMaxPages && freelistCount > 0u) {
        std::vector<uint8_t> trunk(pageSize);
        std::set<uint32_t> visitedTrunks;
        uint32_t curTrunk = firstFreelistTrunk;
        while (curTrunk >= 1u && curTrunk <= ctx.effectiveMaxPages &&
               visitedTrunks.insert(curTrunk).second) {
            ctx.freelistTrunkPages.insert(curTrunk);
            ctx.freelistPages.insert(curTrunk);
            if (!readPageFromContext(ctx, curTrunk, trunk, /*preferLiveWal=*/true)) break;
            const uint32_t nextTrunk = rdBe32(trunk.data());
            const uint32_t leafCnt = rdBe32(trunk.data() + 4u);
            const uint32_t maxLeaves = static_cast<uint32_t>((usableSize - 8u) / 4u);
            const uint32_t safeLeafCnt = std::min<uint32_t>(leafCnt, maxLeaves);
            for (uint32_t i = 0; i < safeLeafCnt; ++i) {
                const uint32_t lp = rdBe32(trunk.data() + 8u + static_cast<size_t>(i) * 4u);
                if (lp >= 1u && lp <= ctx.effectiveMaxPages) {
                    ctx.freelistPages.insert(lp);
                }
            }
            if (nextTrunk == 0u || nextTrunk == curTrunk) break;
            curTrunk = nextTrunk;
        }
    }

    // --- Pass 3: Collect EVERY live leaf cell signature across the effective live DB ---
    std::set<std::string> liveSignatures;
    std::set<std::string> liveTextFields;
    for (uint32_t p = 1u; p <= liveTotalPages; ++p) {
        if (ctx.freelistPages.count(p) != 0u) continue;
        if (!readPageFromContext(ctx, p, pageBuf, /*preferLiveWal=*/true)) continue;
        collectLiveLeafCellSignatures(ctx, pageBuf.data(), p, liveSignatures, liveTextFields);
    }

    std::set<std::string> seen;
    std::set<uint32_t> consumedOverflowPages;

    // --- Pass 4: Carve active base DB pages & WAL-overridden base DB pages ---
    for (uint32_t p = 1u; p <= totalPages && out.size() < maxRecords; ++p) {
        if (ctx.freelistPages.count(p) != 0u && ctx.latestLiveWalOffset.count(p) == 0u) {
            continue; // Freelist pages are carved in Pass 6 after overflow reassembly
        }
        if (!readPageFromContext(ctx, p, pageBuf, /*preferLiveWal=*/false)) break;

        if (ctx.latestLiveWalOffset.count(p) != 0u) {
            // Base page `p` was overridden by a newer committed WAL page: any cell
            // that existed on base page `p` and is no longer in `liveSignatures`
            // was deleted in a WAL transaction!
            scanHistoricalLeafPage(ctx, pageBuf.data(), p, "wal",
                                   /*preferLiveWal=*/false, /*maxWalTxId=*/0u,
                                   /*allowFreelistTrunkRecovery=*/true,
                                   liveSignatures, liveTextFields, seen,
                                   consumedOverflowPages, out, maxRecords);
        } else {
            // Active base page `p` (not overridden by WAL): carve ONLY freeblocks
            // and unallocated slack, NEVER live cells!
            scanLeafTablePageSlack(ctx, pageBuf.data(), p, nullptr,
                                   /*preferLiveWal=*/false, /*maxWalTxId=*/0u,
                                   /*allowFreelistTrunkRecovery=*/true,
                                   liveSignatures, liveTextFields, seen,
                                   consumedOverflowPages, out, maxRecords);
        }
    }

    // --- Pass 5: Carve WAL frames (superseded / uncommitted / stale-salt vs latest live) ---
    if (ctx.walFile && ctx.walFile->is_open()) {
        for (size_t i = 0; i < ctx.walFrames.size() && out.size() < maxRecords; ++i) {
            const auto& frame = ctx.walFrames[i];
            if (!readPageAtOffset(*ctx.walFile, frame.dataOffset, pageSize, pageBuf)) continue;

            const auto liveIt = ctx.latestLiveWalFrameIdx.find(frame.pgno);
            const bool isLatestCommittedForPgno =
                frame.committed && liveIt != ctx.latestLiveWalFrameIdx.end() && liveIt->second == i;

            if (isLatestCommittedForPgno) {
                if (ctx.freelistPages.count(frame.pgno) != 0u) {
                    if (consumedOverflowPages.count(frame.pgno) == 0u) {
                        scanSlackRegion(ctx, pageBuf.data(), usableSize, frame.pgno, 0u, "wal",
                                        /*preferLiveWal=*/true, frame.txId,
                                        /*allowFreelistTrunkRecovery=*/false,
                                        liveSignatures, liveTextFields, seen,
                                        consumedOverflowPages, out, maxRecords);
                    }
                } else {
                    // Latest live WAL page: scan ONLY freeblocks and unallocated slack, NEVER live cells!
                    scanLeafTablePageSlack(ctx, pageBuf.data(), frame.pgno, "wal",
                                           /*preferLiveWal=*/true, frame.txId,
                                           /*allowFreelistTrunkRecovery=*/false,
                                           liveSignatures, liveTextFields, seen,
                                           consumedOverflowPages, out, maxRecords);
                }
            } else {
                // Superseded committed frame, uncommitted frame, or stale-salt historical frame:
                // scan both cells and slack against `liveSignatures` (emitting ONLY deleted rows!).
                scanHistoricalLeafPage(ctx, pageBuf.data(), frame.pgno, "wal",
                                       /*preferLiveWal=*/false, frame.txId,
                                       /*allowFreelistTrunkRecovery=*/false,
                                       liveSignatures, liveTextFields, seen,
                                       consumedOverflowPages, out, maxRecords);
            }
        }
    }

    // --- Pass 6: Carve freelist trunk/leaf pages (skipping already-reassembled overflow pages) ---
    for (uint32_t fp : ctx.freelistPages) {
        if (out.size() >= maxRecords) break;
        if (consumedOverflowPages.count(fp) != 0u) continue;
        if (fp > totalPages) continue;
        if (!readPageFromContext(ctx, fp, pageBuf, /*preferLiveWal=*/false)) continue;
        scanSlackRegion(ctx, pageBuf.data(), usableSize, fp, 0u, "freelist",
                        /*preferLiveWal=*/false, /*maxWalTxId=*/0u,
                        /*allowFreelistTrunkRecovery=*/true,
                        liveSignatures, liveTextFields, seen,
                        consumedOverflowPages, out, maxRecords);
    }

    return out;
}

bool extractMobileArtifacts(const std::string& dbPath, MobileArtifactSummary& out, std::string& errOut) {
    out = MobileArtifactSummary{};
    if (dbPath.empty()) {
        errOut = "empty database path";
        return false;
    }

    sqlite3* db = nullptr;
    if (sqlite3_open_v2(dbPath.c_str(), &db, SQLITE_OPEN_READONLY, nullptr) != SQLITE_OK) {
        errOut = db ? sqlite3_errmsg(db) : "cannot open SQLite database";
        if (db) sqlite3_close(db);
        return false;
    }

    std::string liveJson = "[";
    bool firstLive = true;
    auto pushItem = [&](const std::string& obj) {
        if (!firstLive) liveJson += ",";
        firstLive = false;
        liveJson += obj;
        ++out.liveCount;
    };

    if (tableExists(db, "message") && tableExists(db, "handle")) {
        out.kind = "ios_sms";
        const bool hasAttributedBody = columnExists(db, "message", "attributedBody");
        sqlite3_stmt* st = nullptr;
        if (hasAttributedBody) {
            const char* sql =
                "SELECT COALESCE(h.id,''), COALESCE(m.text,''), m.attributedBody, "
                "COALESCE(m.date,0), COALESCE(m.is_from_me,0) "
                "FROM message m LEFT JOIN handle h ON m.handle_id = h.ROWID LIMIT 5000;";
            if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) == SQLITE_OK) {
                while (sqlite3_step(st) == SQLITE_ROW) {
                    std::string text = colStr(st, 1);
                    if (text.empty() && sqlite3_column_type(st, 2) == SQLITE_BLOB) {
                        const void* blobPtr = sqlite3_column_blob(st, 2);
                        const int blobBytes = sqlite3_column_bytes(st, 2);
                        if (blobPtr && blobBytes > 0) {
                            text = extractAppleTypedstreamText(
                                static_cast<const uint8_t*>(blobPtr),
                                static_cast<size_t>(blobBytes));
                        }
                    }
                    pushItem("{\"type\":\"sms\",\"contact\":\"" + jsonEscape(colStr(st, 0)) +
                             "\",\"text\":\"" + jsonEscape(text) +
                             "\",\"timestamp\":" + std::to_string(sqlite3_column_int64(st, 3)) +
                             ",\"outgoing\":" + (sqlite3_column_int(st, 4) ? "true" : "false") + "}");
                }
                sqlite3_finalize(st);
            }
        } else {
            const char* sql =
                "SELECT COALESCE(h.id,''), COALESCE(m.text,''), COALESCE(m.date,0), COALESCE(m.is_from_me,0) "
                "FROM message m LEFT JOIN handle h ON m.handle_id = h.ROWID LIMIT 5000;";
            if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) == SQLITE_OK) {
                while (sqlite3_step(st) == SQLITE_ROW) {
                    pushItem("{\"type\":\"sms\",\"contact\":\"" + jsonEscape(colStr(st, 0)) +
                             "\",\"text\":\"" + jsonEscape(colStr(st, 1)) +
                             "\",\"timestamp\":" + std::to_string(sqlite3_column_int64(st, 2)) +
                             ",\"outgoing\":" + (sqlite3_column_int(st, 3) ? "true" : "false") + "}");
                }
                sqlite3_finalize(st);
            }
        }
    } else if (tableExists(db, "message") && tableExists(db, "chat") && tableExists(db, "jid")) {
        // Modern Android WhatsApp msgstore.db (2021-2026 schema: message + chat + jid).
        out.kind = "whatsapp_android";
        const char* textExpr = columnExists(db, "message", "text_data")
                                   ? "COALESCE(m.text_data,'')"
                                   : (columnExists(db, "message", "data")
                                          ? "COALESCE(m.data,'')"
                                          : "''");
        const char* tsExpr = columnExists(db, "message", "timestamp")
                                 ? "COALESCE(m.timestamp,0)"
                                 : "0";
        const char* fromMeExpr = columnExists(db, "message", "from_me")
                                     ? "COALESCE(m.from_me,0)"
                                     : "0";
        const std::string sql =
            std::string("SELECT COALESCE(j.raw_string,''), ") + textExpr + ", " +
            tsExpr + ", " + fromMeExpr +
            " FROM message m LEFT JOIN chat c ON m.chat_row_id = c._id "
            "LEFT JOIN jid j ON c.jid_row_id = j._id LIMIT 5000;";
        sqlite3_stmt* st = nullptr;
        if (sqlite3_prepare_v2(db, sql.c_str(), -1, &st, nullptr) == SQLITE_OK) {
            while (sqlite3_step(st) == SQLITE_ROW) {
                pushItem("{\"type\":\"whatsapp\",\"contact\":\"" + jsonEscape(colStr(st, 0)) +
                         "\",\"text\":\"" + jsonEscape(colStr(st, 1)) +
                         "\",\"timestamp\":" + std::to_string(sqlite3_column_int64(st, 2)) +
                         ",\"outgoing\":" + (sqlite3_column_int(st, 3) ? "true" : "false") + "}");
            }
            sqlite3_finalize(st);
        }
    } else if (tableExists(db, "ABPerson")) {
        out.kind = "ios_contacts";
        sqlite3_stmt* st = nullptr;
        const char* sql =
            "SELECT COALESCE(p.First,''), COALESCE(p.Last,''), COALESCE(mv.value,'') "
            "FROM ABPerson p LEFT JOIN ABMultiValue mv ON mv.record_id = p.ROWID LIMIT 5000;";
        if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) == SQLITE_OK) {
            while (sqlite3_step(st) == SQLITE_ROW) {
                pushItem("{\"type\":\"contact\",\"first\":\"" + jsonEscape(colStr(st, 0)) +
                         "\",\"last\":\"" + jsonEscape(colStr(st, 1)) +
                         "\",\"value\":\"" + jsonEscape(colStr(st, 2)) + "\"}");
            }
            sqlite3_finalize(st);
        }
    } else if (tableExists(db, "ZCALLRECORD")) {
        out.kind = "ios_calls";
        sqlite3_stmt* st = nullptr;
        const char* sql =
            "SELECT COALESCE(ZADDRESS,''), COALESCE(ZDURATION,0), COALESCE(ZDATE,0), COALESCE(ZANSWERED,0) "
            "FROM ZCALLRECORD LIMIT 5000;";
        if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) == SQLITE_OK) {
            while (sqlite3_step(st) == SQLITE_ROW) {
                pushItem("{\"type\":\"call\",\"address\":\"" + jsonEscape(colStr(st, 0)) +
                         "\",\"duration\":" + std::to_string(sqlite3_column_double(st, 1)) +
                         ",\"timestamp\":" + std::to_string(sqlite3_column_double(st, 2)) +
                         ",\"answered\":" + (sqlite3_column_int(st, 3) ? "true" : "false") + "}");
            }
            sqlite3_finalize(st);
        }
    } else if (tableExists(db, "ZWAMESSAGE")) {
        out.kind = "whatsapp_ios";
        sqlite3_stmt* st = nullptr;
        const char* sql =
            "SELECT COALESCE(ZFROMJID,''), COALESCE(ZTEXT,''), COALESCE(ZMESSAGEDATE,0) "
            "FROM ZWAMESSAGE LIMIT 5000;";
        if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) == SQLITE_OK) {
            while (sqlite3_step(st) == SQLITE_ROW) {
                pushItem("{\"type\":\"whatsapp\",\"contact\":\"" + jsonEscape(colStr(st, 0)) +
                         "\",\"text\":\"" + jsonEscape(colStr(st, 1)) +
                         "\",\"timestamp\":" + std::to_string(sqlite3_column_double(st, 2)) + "}");
            }
            sqlite3_finalize(st);
        }
    } else if (tableExists(db, "messages")) {
        out.kind = "whatsapp_android";
        sqlite3_stmt* st = nullptr;
        const char* sql =
            "SELECT COALESCE(key_remote_jid,''), COALESCE(data,''), COALESCE(timestamp,0) "
            "FROM messages LIMIT 5000;";
        if (sqlite3_prepare_v2(db, sql, -1, &st, nullptr) == SQLITE_OK) {
            while (sqlite3_step(st) == SQLITE_ROW) {
                pushItem("{\"type\":\"whatsapp\",\"contact\":\"" + jsonEscape(colStr(st, 0)) +
                         "\",\"text\":\"" + jsonEscape(colStr(st, 1)) +
                         "\",\"timestamp\":" + std::to_string(sqlite3_column_int64(st, 2)) + "}");
            }
            sqlite3_finalize(st);
        }
    } else {
        out.kind = "generic_sqlite";
    }
    liveJson += "]";
    sqlite3_close(db);

    const auto deleted = carveSqliteDeletedRecords(dbPath, 2000u);
    out.deletedCount = deleted.size();

    std::string delJson = "[";
    for (size_t i = 0; i < deleted.size(); ++i) {
        if (i > 0) delJson += ",";
        delJson += "{\"source\":\"" + jsonEscape(deleted[i].source) +
                   "\",\"page\":" + std::to_string(deleted[i].pageNumber) +
                   ",\"offset\":" + std::to_string(deleted[i].offsetInPage) +
                   ",\"fields\":[";
        for (size_t k = 0; k < deleted[i].fields.size(); ++k) {
            if (k > 0) delJson += ",";
            delJson += "\"" + jsonEscape(deleted[i].fields[k]) + "\"";
        }
        delJson += "]}";
    }
    delJson += "]";

    out.json = "{\"kind\":\"" + out.kind +
               "\",\"liveCount\":" + std::to_string(out.liveCount) +
               ",\"deletedCount\":" + std::to_string(out.deletedCount) +
               ",\"live\":" + liveJson +
               ",\"deleted\":" + delJson + "}";
    return true;
}

} // namespace forensic
} // namespace byteback
