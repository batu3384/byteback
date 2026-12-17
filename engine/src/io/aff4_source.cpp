#include "io/aff4_source.h"

#include "byteback_io.h"
#include "recovery/path_util.h"

#include <lz4.h>
#include <zlib.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <functional>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace byteback {
namespace aff4 {

namespace {

uint16_t rdLe16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8);
}

uint32_t rdLe32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t rdLe64(const uint8_t* p) {
    return static_cast<uint64_t>(rdLe32(p)) | (static_cast<uint64_t>(rdLe32(p + 4)) << 32);
}

void wrLe16(uint8_t* p, uint16_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

void wrLe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

void wrLe64(uint8_t* p, uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<uint8_t>((v >> (8 * i)) & 0xFFu);
}

std::string toLowerAscii(const std::string& s) {
    std::string out = s;
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

std::string percentDecode(const std::string& s) {
    auto hexVal = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
        if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
        return -1;
    };
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size()) {
            const int hi = hexVal(s[i + 1]);
            const int lo = hexVal(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        out.push_back(s[i]);
    }
    return out;
}

std::string trimSlashes(const std::string& s) {
    size_t a = 0;
    size_t b = s.size();
    while (a < b && s[a] == '/') ++a;
    while (b > a && s[b - 1] == '/') --b;
    return s.substr(a, b - a);
}

bool urnMatchesMemberBase(const std::string& urn,
                          const std::string& memberBase,
                          const std::string& volumeUrn) {
    const std::string normUrn = trimSlashes(urn);
    const std::string normBase = trimSlashes(memberBase);
    if (normUrn.empty() || normBase.empty()) return false;
    if (normBase == normUrn) return true;
    const std::string decBase = trimSlashes(percentDecode(normBase));
    if (decBase == normUrn) return true;
    if ("aff4://" + decBase == normUrn) return true;
    if (!volumeUrn.empty()) {
        const std::string normVol = trimSlashes(volumeUrn);
        if (normVol + "/" + decBase == normUrn) return true;
    }
    return false;
}

// ===========================================================================
// ZIP + Zip64 Central Directory Parser (PKWARE APPNOTE.TXT §4.5.3)
// ===========================================================================

struct ZipEntry {
    std::string name;
    uint16_t method = 0;
    uint64_t compSize = 0;
    uint64_t uncompSize = 0;
    uint64_t localHdrOff = 0;
    uint64_t dataOff = 0;
    bool dataOffResolved = false;
};

bool resolveZipEntryDataOff(std::ifstream& f, uint64_t fileSize, ZipEntry& ze) {
    if (ze.dataOffResolved) return true;
    if (ze.localHdrOff > fileSize || fileSize - ze.localHdrOff < 30ull) return false;
    uint8_t lh[30]{};
    f.clear();
    f.seekg(static_cast<std::streamoff>(ze.localHdrOff), std::ios::beg);
    f.read(reinterpret_cast<char*>(lh), 30);
    if (f.gcount() != 30 || rdLe32(lh) != 0x04034B50u) return false;
    const uint64_t hdrSkip = 30ull + rdLe16(lh + 26) + rdLe16(lh + 28);
    if (hdrSkip > fileSize - ze.localHdrOff) return false;
    ze.dataOff = ze.localHdrOff + hdrSkip;
    if (ze.compSize > fileSize - ze.dataOff) return false;
    ze.dataOffResolved = true;
    return true;
}

bool parseZipCentralDir(std::ifstream& f, uint64_t fileSize, std::vector<ZipEntry>& out) {
    out.clear();
    if (fileSize < 22) return false;

    const size_t tailLen = static_cast<size_t>(std::min<uint64_t>(fileSize, 65557ull));
    std::vector<uint8_t> tail(tailLen);
    f.clear();
    f.seekg(static_cast<std::streamoff>(fileSize - tailLen), std::ios::beg);
    f.read(reinterpret_cast<char*>(tail.data()), static_cast<std::streamsize>(tailLen));
    if (static_cast<size_t>(f.gcount()) != tailLen) return false;

    size_t eocd = std::string::npos;
    for (size_t i = tailLen - 22; ; --i) {
        if (rdLe32(tail.data() + i) == 0x06054B50u) {
            const uint16_t commentLen = rdLe16(tail.data() + i + 20);
            if (i + 22u + commentLen == tailLen) {
                eocd = i;
                break;
            }
        }
        if (i == 0) break;
    }
    if (eocd == std::string::npos) return false;

    const uint64_t eocdFileOff = (fileSize - tailLen) + eocd;
    const uint16_t entries16 = rdLe16(tail.data() + eocd + 10);
    const uint32_t cdSize32 = rdLe32(tail.data() + eocd + 12);
    const uint32_t cdOff32 = rdLe32(tail.data() + eocd + 16);

    uint64_t totalEntries = entries16;
    uint64_t cdSize = cdSize32;
    uint64_t cdOff = cdOff32;
    bool hasZip64Eocd = false;

    // Check for Zip64 EOCD Locator (20 bytes immediately preceding standard EOCD).
    if (eocdFileOff >= 20ull) {
        uint8_t loc[20]{};
        f.clear();
        f.seekg(static_cast<std::streamoff>(eocdFileOff - 20ull), std::ios::beg);
        f.read(reinterpret_cast<char*>(loc), 20);
        if (f.gcount() == 20 && rdLe32(loc) == 0x07064B50u) {
            const uint64_t z64Off = rdLe64(loc + 8);
            if (z64Off > fileSize || fileSize - z64Off < 56ull) return false;
            uint8_t z64[56]{};
            f.clear();
            f.seekg(static_cast<std::streamoff>(z64Off), std::ios::beg);
            f.read(reinterpret_cast<char*>(z64), 56);
            if (f.gcount() != 56 || rdLe32(z64) != 0x06064B50u) return false;
            const uint64_t recSize = rdLe64(z64 + 4);
            if (recSize < 44ull) return false;
            totalEntries = rdLe64(z64 + 32);
            cdSize = rdLe64(z64 + 40);
            cdOff = rdLe64(z64 + 48);
            hasZip64Eocd = true;
        }
    }

    // If standard EOCD carried Zip64 sentinels, a valid Zip64 EOCD was mandatory.
    if (!hasZip64Eocd &&
        (entries16 == 0xFFFFu || cdSize32 == 0xFFFFFFFFu || cdOff32 == 0xFFFFFFFFu)) {
        return false;
    }

    if (cdOff >= fileSize || cdSize > fileSize - cdOff || cdSize > (256ull << 20)) {
        return false;
    }

    std::vector<uint8_t> cd(static_cast<size_t>(cdSize));
    f.clear();
    f.seekg(static_cast<std::streamoff>(cdOff), std::ios::beg);
    f.read(reinterpret_cast<char*>(cd.data()), static_cast<std::streamsize>(cdSize));
    if (static_cast<size_t>(f.gcount()) != cd.size()) return false;

    size_t pos = 0;
    for (uint64_t i = 0; i < totalEntries && pos + 46u <= cd.size(); ++i) {
        if (rdLe32(cd.data() + pos) != 0x02014B50u) break;
        const uint16_t method = rdLe16(cd.data() + pos + 10);
        const uint32_t csz32 = rdLe32(cd.data() + pos + 20);
        const uint32_t usz32 = rdLe32(cd.data() + pos + 24);
        const uint16_t nlen = rdLe16(cd.data() + pos + 28);
        const uint16_t xlen = rdLe16(cd.data() + pos + 30);
        const uint16_t clen = rdLe16(cd.data() + pos + 32);
        const uint16_t diskStart16 = rdLe16(cd.data() + pos + 34);
        const uint32_t lhoff32 = rdLe32(cd.data() + pos + 42);
        if (46ull + nlen + xlen + clen > cd.size() - pos) return false;

        uint64_t csz = csz32;
        uint64_t usz = usz32;
        uint64_t lhoff = lhoff32;
        const bool needUsz64 = (usz32 == 0xFFFFFFFFu);
        const bool needCsz64 = (csz32 == 0xFFFFFFFFu);
        const bool needOff64 = (lhoff32 == 0xFFFFFFFFu);
        const bool needDisk64 = (diskStart16 == 0xFFFFu);
        bool parsedZip64Extra = false;

        if (xlen > 0) {
            const uint8_t* xptr = cd.data() + pos + 46u + nlen;
            size_t ep = 0;
            while (ep + 4u <= xlen) {
                const uint16_t hdrId = rdLe16(xptr + ep);
                const uint16_t dsz = rdLe16(xptr + ep + 2);
                ep += 4u;
                if (dsz > xlen - ep) break;
                if (hdrId == 0x0001u) {
                    const uint8_t* zp = xptr + ep;
                    size_t zoff = 0;
                    if (needUsz64) {
                        if (zoff + 8u > dsz) return false;
                        usz = rdLe64(zp + zoff);
                        zoff += 8u;
                    }
                    if (needCsz64) {
                        if (zoff + 8u > dsz) return false;
                        csz = rdLe64(zp + zoff);
                        zoff += 8u;
                    }
                    if (needOff64) {
                        if (zoff + 8u > dsz) return false;
                        lhoff = rdLe64(zp + zoff);
                        zoff += 8u;
                    }
                    if (needDisk64) {
                        if (zoff + 4u > dsz) return false;
                        zoff += 4u;
                    }
                    parsedZip64Extra = true;
                }
                ep += dsz;
            }
        }
        if ((needUsz64 || needCsz64 || needOff64) && !parsedZip64Extra) {
            return false;
        }

        ZipEntry ze;
        ze.name.assign(reinterpret_cast<const char*>(cd.data() + pos + 46u), nlen);
        ze.method = method;
        ze.compSize = csz;
        ze.uncompSize = usz;
        ze.localHdrOff = lhoff;
        out.push_back(std::move(ze));

        pos += 46u + nlen + xlen + clen;
    }
    return !out.empty();
}

bool readZipEntryBytes(std::ifstream& f, uint64_t fileSize, ZipEntry& ze,
                       std::vector<uint8_t>& out) {
    if (!resolveZipEntryDataOff(f, fileSize, ze)) return false;
    if (ze.compSize > (64ull << 20) || ze.uncompSize > (64ull << 20)) return false;

    std::vector<uint8_t> comp(static_cast<size_t>(ze.compSize));
    if (!comp.empty()) {
        f.clear();
        f.seekg(static_cast<std::streamoff>(ze.dataOff), std::ios::beg);
        f.read(reinterpret_cast<char*>(comp.data()), static_cast<std::streamsize>(comp.size()));
        if (static_cast<size_t>(f.gcount()) != comp.size()) return false;
    }
    if (ze.method == 0) {
        out = std::move(comp);
        return true;
    }
    if (ze.method == 8) {
        out.resize(static_cast<size_t>(ze.uncompSize));
        z_stream zs{};
        if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) return false;
        zs.next_in = comp.data();
        zs.avail_in = static_cast<uInt>(comp.size());
        zs.next_out = out.data();
        zs.avail_out = static_cast<uInt>(out.size());
        const int rc = inflate(&zs, Z_FINISH);
        inflateEnd(&zs);
        return rc == Z_STREAM_END && zs.avail_out == 0;
    }
    return false;
}

// ===========================================================================
// Pure-C++ Snappy Block Decompressor (Google Snappy format_description.txt)
// ===========================================================================

bool snappyDecompress(const uint8_t* src, size_t srcLen,
                      size_t maxOutLen, std::vector<uint8_t>& out) {
    out.clear();
    if (!src || srcLen == 0) return false;

    // 1. Decode base-128 LE uncompressed-length varint (uint32_t).
    size_t pos = 0;
    uint32_t uncompLen = 0;
    uint32_t shift = 0;
    bool varintDone = false;
    while (pos < srcLen && shift < 35u) {
        const uint8_t b = src[pos++];
        if (shift == 28u && (b & 0xF0u) != 0) return false;
        uncompLen |= static_cast<uint32_t>(b & 0x7Fu) << shift;
        if ((b & 0x80u) == 0) {
            varintDone = true;
            break;
        }
        shift += 7u;
    }
    if (!varintDone || uncompLen > maxOutLen) return false;

    out.resize(uncompLen);
    uint8_t* dst = out.data();
    size_t outPos = 0;

    // 2. Decode literals and back-reference copies.
    while (pos < srcLen) {
        const uint8_t tag = src[pos++];
        const uint8_t elemType = tag & 0x03u;
        if (elemType == 0u) {
            const uint32_t lenTag = static_cast<uint32_t>(tag >> 2);
            uint64_t litLen = 0;
            if (lenTag < 60u) {
                litLen = static_cast<uint64_t>(lenTag) + 1ull;
            } else {
                const size_t nBytes = static_cast<size_t>(lenTag - 59u);
                if (nBytes > srcLen - pos) return false;
                uint32_t v = 0;
                for (size_t i = 0; i < nBytes; ++i) {
                    v |= static_cast<uint32_t>(src[pos + i]) << (8u * i);
                }
                pos += nBytes;
                litLen = static_cast<uint64_t>(v) + 1ull;
            }
            if (litLen > srcLen - pos || litLen > uncompLen - outPos) return false;
            std::memcpy(dst + outPos, src + pos, static_cast<size_t>(litLen));
            pos += static_cast<size_t>(litLen);
            outPos += static_cast<size_t>(litLen);
        } else {
            uint32_t copyLen = 0;
            uint32_t copyOff = 0;
            if (elemType == 1u) {
                if (pos + 1u > srcLen) return false;
                copyLen = static_cast<uint32_t>((tag >> 2) & 0x07u) + 4u;
                copyOff = (static_cast<uint32_t>(tag & 0xE0u) << 3) |
                          static_cast<uint32_t>(src[pos++]);
            } else if (elemType == 2u) {
                if (pos + 2u > srcLen) return false;
                copyLen = static_cast<uint32_t>(tag >> 2) + 1u;
                copyOff = static_cast<uint32_t>(rdLe16(src + pos));
                pos += 2u;
            } else {
                if (pos + 4u > srcLen) return false;
                copyLen = static_cast<uint32_t>(tag >> 2) + 1u;
                copyOff = rdLe32(src + pos);
                pos += 4u;
            }
            if (copyOff == 0u || copyOff > outPos || copyLen > uncompLen - outPos) {
                return false;
            }
            // Byte-by-byte copy preserves overlapping RLE semantics (copyOff < copyLen).
            for (uint32_t k = 0; k < copyLen; ++k) {
                dst[outPos] = dst[outPos - copyOff];
                ++outPos;
            }
        }
    }
    return outPos == uncompLen;
}

// ===========================================================================
// RDF/Turtle Subject-Block Parser for information.turtle
// ===========================================================================

constexpr const char* kRdfTypeIri = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
constexpr const char* kAff4Ns = "http://aff4.org/Schema#";

struct TurtleValue {
    std::string text;
    bool isIri = false;
};

struct TurtleSubject {
    std::string urn;
    std::vector<std::string> types;
    std::unordered_map<std::string, std::vector<TurtleValue>> props;
};

struct TurtleGraph {
    std::unordered_map<std::string, TurtleSubject> subjects;
    std::vector<std::string> subjectOrder;
};

enum class TTokKind { Eof, Iri, Word, String, Punct };

struct TTok {
    TTokKind kind = TTokKind::Eof;
    std::string text;
};

class TurtleLexer {
public:
    explicit TurtleLexer(const std::string& src) : s_(src) {}

    TTok next() {
        skipWsAndComments();
        if (pos_ >= s_.size()) return {TTokKind::Eof, {}};
        const char c = s_[pos_];

        if (c == '<') {
            ++pos_;
            const size_t start = pos_;
            while (pos_ < s_.size() && s_[pos_] != '>' && s_[pos_] != '\n' && s_[pos_] != '\r') {
                ++pos_;
            }
            std::string iri = s_.substr(start, pos_ - start);
            if (pos_ < s_.size() && s_[pos_] == '>') ++pos_;
            return {TTokKind::Iri, std::move(iri)};
        }

        if (c == '"' || c == '\'') {
            return lexString(c);
        }

        if (c == '.' || c == ';' || c == ',' || c == '[' || c == ']' || c == '(' || c == ')') {
            ++pos_;
            return {TTokKind::Punct, std::string(1, c)};
        }

        // Word: @prefix, PREFIX, prefixed name (aff4:size), bare number, or keyword `a`.
        const size_t start = pos_;
        while (pos_ < s_.size()) {
            const char ch = s_[pos_];
            if (std::isspace(static_cast<unsigned char>(ch)) ||
                ch == ';' || ch == ',' || ch == '<' || ch == '>' ||
                ch == '"' || ch == '\'' || ch == '#' ||
                ch == '[' || ch == ']' || ch == '(' || ch == ')') {
                break;
            }
            ++pos_;
        }
        // In Turtle, a trailing '.' terminates the statement rather than the word.
        while (pos_ > start && s_[pos_ - 1] == '.') {
            --pos_;
        }
        if (pos_ == start) {
            ++pos_;
            return {TTokKind::Punct, std::string(1, c)};
        }
        return {TTokKind::Word, s_.substr(start, pos_ - start)};
    }

private:
    void skipWsAndComments() {
        while (pos_ < s_.size()) {
            const char c = s_[pos_];
            if (std::isspace(static_cast<unsigned char>(c))) {
                ++pos_;
            } else if (c == '#') {
                while (pos_ < s_.size() && s_[pos_] != '\n') ++pos_;
            } else {
                break;
            }
        }
    }

    TTok lexString(char quote) {
        std::string val;
        const bool triple = (pos_ + 2 < s_.size() &&
                             s_[pos_ + 1] == quote && s_[pos_ + 2] == quote);
        pos_ += triple ? 3 : 1;
        while (pos_ < s_.size()) {
            if (triple) {
                if (pos_ + 2 < s_.size() &&
                    s_[pos_] == quote && s_[pos_ + 1] == quote && s_[pos_ + 2] == quote) {
                    pos_ += 3;
                    break;
                }
            } else if (s_[pos_] == quote) {
                ++pos_;
                break;
            }
            if (s_[pos_] == '\\' && pos_ + 1 < s_.size()) {
                ++pos_;
                const char esc = s_[pos_++];
                if (esc == 'n') val.push_back('\n');
                else if (esc == 'r') val.push_back('\r');
                else if (esc == 't') val.push_back('\t');
                else val.push_back(esc);
            } else {
                val.push_back(s_[pos_++]);
            }
        }
        // Skip optional ^^datatype or @lang tag attached to the string literal.
        if (pos_ + 1 < s_.size() && s_[pos_] == '^' && s_[pos_ + 1] == '^') {
            pos_ += 2;
            if (pos_ < s_.size() && s_[pos_] == '<') {
                while (pos_ < s_.size() && s_[pos_] != '>') ++pos_;
                if (pos_ < s_.size()) ++pos_;
            } else {
                while (pos_ < s_.size() &&
                       !std::isspace(static_cast<unsigned char>(s_[pos_])) &&
                       s_[pos_] != ';' && s_[pos_] != ',' && s_[pos_] != '.') {
                    ++pos_;
                }
            }
        } else if (pos_ < s_.size() && s_[pos_] == '@') {
            ++pos_;
            while (pos_ < s_.size() &&
                   (std::isalnum(static_cast<unsigned char>(s_[pos_])) || s_[pos_] == '-')) {
                ++pos_;
            }
        }
        return {TTokKind::String, std::move(val)};
    }

    const std::string& s_;
    size_t pos_ = 0;
};

std::string expandTerm(const TTok& tok,
                       const std::unordered_map<std::string, std::string>& prefixes,
                       bool& isIriOut) {
    if (tok.kind == TTokKind::Iri) {
        isIriOut = true;
        return tok.text;
    }
    if (tok.kind == TTokKind::Word) {
        if (tok.text == "a") {
            isIriOut = true;
            return kRdfTypeIri;
        }
        const size_t colon = tok.text.find(':');
        if (colon != std::string::npos) {
            const std::string pfx = tok.text.substr(0, colon);
            const std::string local = tok.text.substr(colon + 1);
            const auto it = prefixes.find(pfx);
            if (it != prefixes.end()) {
                isIriOut = true;
                return it->second + local;
            }
        }
    }
    isIriOut = false;
    return tok.text;
}

void skipBracketed(std::vector<TTok>& toks, size_t& idx, char openCh, char closeCh) {
    int depth = 1;
    ++idx;
    while (idx < toks.size() && depth > 0) {
        if (toks[idx].kind == TTokKind::Punct && toks[idx].text.size() == 1) {
            if (toks[idx].text[0] == openCh) ++depth;
            else if (toks[idx].text[0] == closeCh) --depth;
        }
        ++idx;
    }
}

TurtleGraph parseTurtle(const std::string& text) {
    TurtleGraph graph;
    std::unordered_map<std::string, std::string> prefixes;
    prefixes["aff4"] = kAff4Ns;
    prefixes["rdf"] = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";
    prefixes["xsd"] = "http://www.w3.org/2001/XMLSchema#";

    TurtleLexer lex(text);
    std::vector<TTok> toks;
    while (true) {
        TTok t = lex.next();
        if (t.kind == TTokKind::Eof) break;
        toks.push_back(std::move(t));
    }

    size_t i = 0;
    while (i < toks.size()) {
        if (toks[i].kind == TTokKind::Punct && toks[i].text == ".") {
            ++i;
            continue;
        }
        if (toks[i].kind == TTokKind::Word) {
            const std::string low = toLowerAscii(toks[i].text);
            if (low == "@prefix" || low == "prefix") {
                ++i;
                if (i + 1 < toks.size() &&
                    toks[i].kind == TTokKind::Word &&
                    toks[i + 1].kind == TTokKind::Iri) {
                    std::string pfx = toks[i].text;
                    if (!pfx.empty() && pfx.back() == ':') pfx.pop_back();
                    prefixes[pfx] = toks[i + 1].text;
                    i += 2;
                    if (i < toks.size() && toks[i].kind == TTokKind::Punct && toks[i].text == ".") {
                        ++i;
                    }
                    continue;
                }
            } else if (low == "@base" || low == "base") {
                ++i;
                if (i < toks.size() && toks[i].kind == TTokKind::Iri) ++i;
                if (i < toks.size() && toks[i].kind == TTokKind::Punct && toks[i].text == ".") {
                    ++i;
                }
                continue;
            }
        }

        // Subject token.
        if (toks[i].kind == TTokKind::Punct && toks[i].text == "[") {
            skipBracketed(toks, i, '[', ']');
            continue;
        }
        bool subjIsIri = false;
        const std::string subjUrn = expandTerm(toks[i], prefixes, subjIsIri);
        ++i;
        if (!subjIsIri || subjUrn.empty()) {
            while (i < toks.size() && !(toks[i].kind == TTokKind::Punct && toks[i].text == ".")) {
                ++i;
            }
            if (i < toks.size()) ++i;
            continue;
        }

        auto it = graph.subjects.find(subjUrn);
        if (it == graph.subjects.end()) {
            graph.subjectOrder.push_back(subjUrn);
            it = graph.subjects.emplace(subjUrn, TurtleSubject{subjUrn, {}, {}}).first;
        }
        TurtleSubject& subj = it->second;

        // Predicate-object list for this subject until '.'
        while (i < toks.size()) {
            if (toks[i].kind == TTokKind::Punct && toks[i].text == ".") {
                ++i;
                break;
            }
            if (toks[i].kind == TTokKind::Punct && toks[i].text == ";") {
                ++i;
                continue;
            }

            bool predIsIri = false;
            const std::string pred = expandTerm(toks[i], prefixes, predIsIri);
            ++i;
            if (!predIsIri || pred.empty()) {
                while (i < toks.size() &&
                       !(toks[i].kind == TTokKind::Punct &&
                         (toks[i].text == ";" || toks[i].text == "."))) {
                    ++i;
                }
                continue;
            }

            // Object list separated by ','
            while (i < toks.size()) {
                if (toks[i].kind == TTokKind::Punct &&
                    (toks[i].text == ";" || toks[i].text == ".")) {
                    break;
                }
                if (toks[i].kind == TTokKind::Punct && toks[i].text == "[") {
                    skipBracketed(toks, i, '[', ']');
                } else if (toks[i].kind == TTokKind::Punct && toks[i].text == "(") {
                    skipBracketed(toks, i, '(', ')');
                } else {
                    bool objIsIri = false;
                    std::string objVal = expandTerm(toks[i], prefixes, objIsIri);
                    ++i;
                    if (pred == kRdfTypeIri) {
                        subj.types.push_back(objVal);
                    } else {
                        subj.props[pred].push_back({std::move(objVal), objIsIri});
                    }
                }
                if (i < toks.size() && toks[i].kind == TTokKind::Punct && toks[i].text == ",") {
                    ++i;
                    continue;
                }
                break;
            }
        }
    }
    return graph;
}

bool aff4PropMatches(const std::string& predIri, const char* localName) {
    const std::string expect = std::string(kAff4Ns) + localName;
    if (predIri == expect) return true;
    const size_t hashPos = predIri.rfind('#');
    if (hashPos != std::string::npos &&
        predIri.find("aff4") != std::string::npos &&
        predIri.substr(hashPos + 1) == localName) {
        return true;
    }
    return false;
}

bool subjectHasAff4Type(const TurtleSubject& s, const char* typeLocal) {
    for (const auto& t : s.types) {
        if (aff4PropMatches(t, typeLocal)) return true;
    }
    return false;
}

bool getSubjectPropStr(const TurtleSubject& s, const char* localName, std::string& out) {
    const auto exact = s.props.find(std::string(kAff4Ns) + localName);
    if (exact != s.props.end() && !exact->second.empty()) {
        out = exact->second.front().text;
        return true;
    }
    for (const auto& kv : s.props) {
        if (aff4PropMatches(kv.first, localName) && !kv.second.empty()) {
            out = kv.second.front().text;
            return true;
        }
    }
    return false;
}

bool parseStrictU64(const std::string& s, uint64_t& out) {
    if (s.empty()) return false;
    uint64_t val = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        const uint64_t d = static_cast<uint64_t>(c - '0');
        if (val > (UINT64_MAX - d) / 10ull) return false;
        val = val * 10ull + d;
    }
    out = val;
    return true;
}

bool getSubjectPropU64(const TurtleSubject& s, const char* localName, uint64_t& out) {
    std::string raw;
    if (!getSubjectPropStr(s, localName, raw)) return false;
    return parseStrictU64(raw, out);
}

// ===========================================================================
// AFF4 Compression URI Resolution
// ===========================================================================

enum class Aff4Compression { Stored, Deflate, Lz4, Snappy };

bool parseCompressionMethod(const TurtleSubject& s, Aff4Compression& out, std::string& errOut) {
    std::string uri;
    if (!getSubjectPropStr(s, "compressionMethod", uri)) {
        // Per AFF4 v1.0 spec, omitted aff4:compressionMethod defaults to Stored.
        out = Aff4Compression::Stored;
        return true;
    }
    const std::string low = toLowerAscii(uri);
    if (low == "http://aff4.org/schema#nullcompressor" ||
        low == "https://aff4.org/schema#nullcompressor" ||
        low == "http://aff4.org/schema#stored" ||
        low == "http://aff4.org/compression/stored" ||
        low == "https://aff4.org/compression/stored") {
        out = Aff4Compression::Stored;
        return true;
    }
    if (low == "https://www.ietf.org/rfc/rfc1950.txt" ||
        low == "http://www.ietf.org/rfc/rfc1950.txt" ||
        low == "https://www.ietf.org/rfc/rfc1951.txt" ||
        low == "http://www.ietf.org/rfc/rfc1951.txt" ||
        low == "http://aff4.org/compression/deflate" ||
        low == "https://aff4.org/compression/deflate" ||
        low == "http://aff4.org/schema#deflate") {
        out = Aff4Compression::Deflate;
        return true;
    }
    if (low == "https://code.google.com/p/lz4/" ||
        low == "http://code.google.com/p/lz4/" ||
        low == "https://code.google.com/p/lz4" ||
        low == "http://code.google.com/p/lz4" ||
        low == "https://github.com/lz4/lz4" ||
        low == "http://aff4.org/compression/lz4" ||
        low == "https://aff4.org/compression/lz4" ||
        low == "http://aff4.org/schema#lz4") {
        out = Aff4Compression::Lz4;
        return true;
    }
    if (low == "http://code.google.com/p/snappy/" ||
        low == "https://code.google.com/p/snappy/" ||
        low == "http://code.google.com/p/snappy" ||
        low == "https://code.google.com/p/snappy" ||
        low == "https://github.com/google/snappy" ||
        low == "http://aff4.org/compression/snappy" ||
        low == "https://aff4.org/compression/snappy" ||
        low == "http://aff4.org/schema#snappy") {
        out = Aff4Compression::Snappy;
        return true;
    }
    errOut = "unsupported AFF4 compressionMethod: " + uri;
    return false;
}

// ===========================================================================
// Multi-Bevy aff4:ImageStream ByteSource
// ===========================================================================

struct BevyChunk {
    uint64_t offsetInBevy = 0;
    uint32_t length = 0;
};

struct BevySegment {
    uint64_t dataOff = 0;
    uint64_t dataSize = 0;
    std::vector<BevyChunk> chunks;
};

class Aff4ImageStreamSource final : public ByteSource {
public:
    Aff4ImageStreamSource(std::string path,
                          uint64_t logicalSize,
                          uint32_t chunkSize,
                          uint32_t chunksPerSegment,
                          Aff4Compression comp,
                          std::unordered_map<uint32_t, BevySegment> bevies)
        : path_(std::move(path)),
          logicalSize_(logicalSize),
          chunkSize_(chunkSize),
          chunksPerSegment_(chunksPerSegment),
          comp_(comp),
          bevies_(std::move(bevies)) {
        file_.open(utf8Path(path_), std::ios::binary);
    }

    uint64_t size() const override { return logicalSize_; }
    std::string lastError() const override {
        std::lock_guard<std::mutex> lock(mu_);
        return lastErr_;
    }

    bool read(uint64_t offset, uint8_t* buf, size_t len) override {
        if (!buf) return false;
        if (len == 0) return true;
        if (offset >= logicalSize_ || len > logicalSize_ - offset) return false;

        std::lock_guard<std::mutex> lock(mu_);
        if (!file_.is_open()) {
            lastErr_ = "AFF4 container file not open";
            return false;
        }
        size_t done = 0;
        while (done < len) {
            const uint64_t cur = offset + done;
            const uint64_t cIdx = cur / chunkSize_;
            const size_t inChunk = static_cast<size_t>(cur % chunkSize_);
            const size_t validChunk = static_cast<size_t>(
                std::min<uint64_t>(chunkSize_, logicalSize_ - cIdx * chunkSize_));
            const size_t take = std::min<size_t>(len - done, validChunk - inChunk);
            if (cachedChunkIdx_ != cIdx) {
                if (!decodeChunkLocked(cIdx, validChunk)) return false;
            }
            std::memcpy(buf + done, cachedChunkPlain_.data() + inChunk, take);
            done += take;
        }
        return true;
    }

private:
    bool decodeChunkLocked(uint64_t cIdx, size_t expectedLen) {
        const uint64_t bevyId64 = cIdx / chunksPerSegment_;
        const uint64_t localIdx = cIdx % chunksPerSegment_;
        if (bevyId64 > 0xFFFFFFFFull) {
            cachedChunkPlain_.assign(expectedLen, 0);
            cachedChunkIdx_ = cIdx;
            return true;
        }
        const auto bit = bevies_.find(static_cast<uint32_t>(bevyId64));
        if (bit == bevies_.end() || localIdx >= bit->second.chunks.size()) {
            cachedChunkPlain_.assign(expectedLen, 0);
            cachedChunkIdx_ = cIdx;
            return true;
        }
        const BevySegment& seg = bit->second;
        const BevyChunk& c = seg.chunks[static_cast<size_t>(localIdx)];
        if (c.length == 0) {
            cachedChunkPlain_.assign(expectedLen, 0);
            cachedChunkIdx_ = cIdx;
            return true;
        }
        if (c.length > chunkSize_ + 65536u) {
            lastErr_ = "AFF4 chunk length exceeds bounds";
            return false;
        }
        std::vector<uint8_t> raw(c.length);
        file_.clear();
        file_.seekg(static_cast<std::streamoff>(seg.dataOff + c.offsetInBevy), std::ios::beg);
        file_.read(reinterpret_cast<char*>(raw.data()), static_cast<std::streamsize>(raw.size()));
        if (static_cast<size_t>(file_.gcount()) != raw.size()) {
            lastErr_ = "failed reading AFF4 chunk data";
            return false;
        }

        // Per AFF4 v1.0 spec: if stored length == uncompressed chunk length,
        // the chunk was not compressible and is stored uncompressed.
        if (comp_ == Aff4Compression::Stored || raw.size() == expectedLen) {
            if (raw.size() != expectedLen) {
                lastErr_ = "AFF4 stored chunk size mismatch";
                return false;
            }
            cachedChunkPlain_ = std::move(raw);
            cachedChunkIdx_ = cIdx;
            return true;
        }
        if (comp_ == Aff4Compression::Deflate) {
            cachedChunkPlain_.resize(expectedLen);
            uLongf dstLen = static_cast<uLongf>(expectedLen);
            if (::uncompress(cachedChunkPlain_.data(), &dstLen,
                             raw.data(), static_cast<uLong>(raw.size())) == Z_OK &&
                dstLen == static_cast<uLongf>(expectedLen)) {
                cachedChunkIdx_ = cIdx;
                return true;
            }
            // RFC 1951 raw deflate fallback.
            z_stream zs{};
            if (inflateInit2(&zs, -MAX_WBITS) != Z_OK) {
                lastErr_ = "AFF4 deflate init failed";
                return false;
            }
            zs.next_in = raw.data();
            zs.avail_in = static_cast<uInt>(raw.size());
            zs.next_out = cachedChunkPlain_.data();
            zs.avail_out = static_cast<uInt>(cachedChunkPlain_.size());
            const int rc = inflate(&zs, Z_FINISH);
            inflateEnd(&zs);
            if (rc != Z_STREAM_END || zs.avail_out != 0) {
                cachedChunkPlain_.clear();
                cachedChunkIdx_ = UINT64_MAX;
                lastErr_ = "AFF4 deflate decompression failed";
                return false;
            }
            cachedChunkIdx_ = cIdx;
            return true;
        }
        if (comp_ == Aff4Compression::Lz4) {
            cachedChunkPlain_.resize(expectedLen);
            const int got = LZ4_decompress_safe(
                reinterpret_cast<const char*>(raw.data()),
                reinterpret_cast<char*>(cachedChunkPlain_.data()),
                static_cast<int>(raw.size()),
                static_cast<int>(expectedLen));
            if (got != static_cast<int>(expectedLen)) {
                cachedChunkPlain_.clear();
                cachedChunkIdx_ = UINT64_MAX;
                lastErr_ = "AFF4 LZ4 decompression failed";
                return false;
            }
            cachedChunkIdx_ = cIdx;
            return true;
        }
        if (comp_ == Aff4Compression::Snappy) {
            std::vector<uint8_t> plain;
            if (!snappyDecompress(raw.data(), raw.size(), expectedLen, plain) ||
                plain.size() != expectedLen) {
                cachedChunkPlain_.clear();
                cachedChunkIdx_ = UINT64_MAX;
                lastErr_ = "AFF4 Snappy decompression failed";
                return false;
            }
            cachedChunkPlain_ = std::move(plain);
            cachedChunkIdx_ = cIdx;
            return true;
        }
        lastErr_ = "unknown AFF4 compression mode";
        return false;
    }

    std::string path_;
    uint64_t logicalSize_ = 0;
    uint32_t chunkSize_ = 32768u;
    uint32_t chunksPerSegment_ = 1024u;
    Aff4Compression comp_ = Aff4Compression::Deflate;
    std::unordered_map<uint32_t, BevySegment> bevies_;
    mutable std::mutex mu_;
    std::ifstream file_;
    uint64_t cachedChunkIdx_ = UINT64_MAX;
    std::vector<uint8_t> cachedChunkPlain_;
    std::string lastErr_;
};

// ===========================================================================
// aff4:Map ByteSource (<map>/map binary 28B points + <map>/idx target URNs)
// ===========================================================================

struct MapPoint {
    uint64_t mappedOffset = 0;
    uint64_t length = 0;
    uint64_t targetOffset = 0;
    uint32_t targetId = 0;
};

enum class MapTargetKind { Zero, UnknownData, Stream };

struct MapTarget {
    MapTargetKind kind = MapTargetKind::Zero;
    std::unique_ptr<ByteSource> stream;
};

class Aff4MapByteSource final : public ByteSource {
public:
    Aff4MapByteSource(uint64_t logicalSize,
                      std::vector<MapPoint> points,
                      std::vector<MapTarget> targets)
        : logicalSize_(logicalSize),
          points_(std::move(points)),
          targets_(std::move(targets)) {}

    uint64_t size() const override { return logicalSize_; }

    bool read(uint64_t offset, uint8_t* buf, size_t len) override {
        if (!buf) return false;
        if (len == 0) return true;
        if (offset >= logicalSize_ || len > logicalSize_ - offset) return false;

        size_t done = 0;
        while (done < len) {
            const uint64_t cur = offset + done;
            // First point with mappedOffset > cur.
            const auto it = std::upper_bound(
                points_.begin(), points_.end(), cur,
                [](uint64_t pos, const MapPoint& p) { return pos < p.mappedOffset; });

            if (it != points_.begin()) {
                const MapPoint& prev = *(it - 1);
                const uint64_t runEnd =
                    std::min<uint64_t>(logicalSize_, prev.mappedOffset + prev.length);
                if (cur >= prev.mappedOffset && cur < runEnd) {
                    const uint64_t inRun = cur - prev.mappedOffset;
                    const size_t take = static_cast<size_t>(
                        std::min<uint64_t>(len - done, runEnd - cur));
                    const MapTarget& tgt = targets_[prev.targetId];
                    if (tgt.kind == MapTargetKind::Zero ||
                        tgt.kind == MapTargetKind::UnknownData) {
                        std::memset(buf + done, 0, take);
                    } else {
                        if (!tgt.stream ||
                            !tgt.stream->read(prev.targetOffset + inRun, buf + done, take)) {
                            return false;
                        }
                    }
                    done += take;
                    continue;
                }
            }

            // Unmapped gap -> reads as zero bytes per AFF4 Map semantics.
            const uint64_t gapEnd =
                (it != points_.end())
                    ? std::min<uint64_t>(it->mappedOffset, logicalSize_)
                    : logicalSize_;
            if (gapEnd <= cur) return false;
            const size_t take =
                static_cast<size_t>(std::min<uint64_t>(len - done, gapEnd - cur));
            std::memset(buf + done, 0, take);
            done += take;
        }
        return true;
    }

private:
    uint64_t logicalSize_ = 0;
    std::vector<MapPoint> points_;
    std::vector<MapTarget> targets_;
};

// ===========================================================================
// Container Opening Helpers (ImageStream & Map)
// ===========================================================================

bool parseBevyIndexName(const std::string& zipName,
                        std::string& baseOut,
                        uint32_t& bevyIdOut) {
    if (zipName.size() <= 6 || zipName.compare(zipName.size() - 6, 6, ".index") != 0) {
        return false;
    }
    const std::string stem = zipName.substr(0, zipName.size() - 6);
    const size_t slash = stem.rfind('/');
    if (slash == std::string::npos || slash == 0 || slash + 1 >= stem.size()) return false;
    const std::string idStr = stem.substr(slash + 1);
    uint64_t idVal = 0;
    if (idStr.size() > 10 || !parseStrictU64(idStr, idVal) || idVal > 0xFFFFFFFFull) {
        return false;
    }
    baseOut = stem.substr(0, slash);
    bevyIdOut = static_cast<uint32_t>(idVal);
    return true;
}

bool isSymbolicZeroUrn(const std::string& urn) {
    const std::string low = toLowerAscii(urn);
    return low == "http://aff4.org/schema#zero" ||
           low == "https://aff4.org/schema#zero" ||
           low == "aff4:zero" ||
           low == "aff4://zero";
}

bool isSymbolicUnknownUrn(const std::string& urn) {
    const std::string low = toLowerAscii(urn);
    return low == "http://aff4.org/schema#unknowndata" ||
           low == "https://aff4.org/schema#unknowndata" ||
           low == "aff4:unknowndata" ||
           low == "aff4://unknowndata" ||
           low == "http://aff4.org/schema#unreadabledata" ||
           low == "aff4:unreadabledata";
}

std::unique_ptr<ByteSource> openImageStreamFromGraph(
    const std::string& path,
    std::ifstream& f,
    uint64_t fileSize,
    std::vector<ZipEntry>& entries,
    const TurtleSubject& subj,
    const std::string& volumeUrn,
    std::string& errOut) {

    Aff4Compression comp = Aff4Compression::Stored;
    if (!parseCompressionMethod(subj, comp, errOut)) return nullptr;

    uint64_t logicalSize = 0;
    getSubjectPropU64(subj, "size", logicalSize);

    uint64_t chunkSize64 = 32768ull;
    if (!getSubjectPropU64(subj, "chunkSize", chunkSize64) ||
        chunkSize64 == 0 || chunkSize64 > (4ull << 20)) {
        chunkSize64 = 32768ull;
    }
    const uint32_t chunkSize = static_cast<uint32_t>(chunkSize64);

    uint64_t cps64 = 1024ull;
    const bool hasCps = getSubjectPropU64(subj, "chunksPerSegment", cps64);
    if (!hasCps || cps64 == 0 || cps64 > 0xFFFFFFFFull) cps64 = 1024ull;
    uint32_t chunksPerSegment = static_cast<uint32_t>(cps64);

    // Collect ALL <base>/<NNNNNNNN>.index entries matching this stream URN.
    struct MatchedIndex {
        uint32_t bevyId = 0;
        size_t idxEntryPos = 0;
        std::string bevyDataName;
    };
    std::vector<MatchedIndex> matched;
    for (size_t i = 0; i < entries.size(); ++i) {
        std::string base;
        uint32_t bevyId = 0;
        if (!parseBevyIndexName(entries[i].name, base, bevyId)) continue;
        if (!urnMatchesMemberBase(subj.urn, base, volumeUrn)) continue;
        matched.push_back({bevyId, i, entries[i].name.substr(0, entries[i].name.size() - 6)});
    }
    if (matched.empty()) {
        errOut = "AFF4 ImageStream has no matching bevy .index entries: " + subj.urn;
        return nullptr;
    }
    std::sort(matched.begin(), matched.end(),
              [](const MatchedIndex& a, const MatchedIndex& b) {
                  return a.bevyId < b.bevyId;
              });

    std::unordered_map<std::string, size_t> nameToEntry;
    nameToEntry.reserve(entries.size());
    for (size_t i = 0; i < entries.size(); ++i) {
        nameToEntry[entries[i].name] = i;
    }

    std::unordered_map<uint32_t, BevySegment> bevies;
    uint64_t maxEndChunk = 0;
    for (const auto& m : matched) {
        const auto dit = nameToEntry.find(m.bevyDataName);
        if (dit == nameToEntry.end()) {
            errOut = "AFF4 missing bevy data member: " + m.bevyDataName;
            return nullptr;
        }
        ZipEntry& dataEntry = entries[dit->second];
        if (dataEntry.method != 0) {
            errOut = "AFF4 bevy data member must be Stored (uncompressed ZIP method)";
            return nullptr;
        }
        if (!resolveZipEntryDataOff(f, fileSize, dataEntry)) {
            errOut = "AFF4 failed resolving bevy local header";
            return nullptr;
        }

        std::vector<uint8_t> idxBytes;
        if (!readZipEntryBytes(f, fileSize, entries[m.idxEntryPos], idxBytes)) {
            errOut = "AFF4 failed reading bevy .index member";
            return nullptr;
        }
        if ((idxBytes.size() % 12u) != 0) {
            errOut = "AFF4 bevy.index size is not a multiple of 12 bytes";
            return nullptr;
        }
        const size_t nChunks = idxBytes.size() / 12u;
        BevySegment seg;
        seg.dataOff = dataEntry.dataOff;
        seg.dataSize = dataEntry.uncompSize;
        seg.chunks.reserve(nChunks);
        for (size_t c = 0; c < nChunks; ++c) {
            const uint64_t off = rdLe64(idxBytes.data() + c * 12u);
            const uint32_t len = rdLe32(idxBytes.data() + c * 12u + 8u);
            if (off > dataEntry.compSize || len > dataEntry.compSize - off) {
                errOut = "AFF4 bevy.index chunk out of bounds";
                return nullptr;
            }
            seg.chunks.push_back({off, len});
        }

        if (!hasCps && matched.size() == 1 && m.bevyId == 0 && nChunks > chunksPerSegment) {
            chunksPerSegment = static_cast<uint32_t>(nChunks);
        }
        const uint64_t endChunk =
            static_cast<uint64_t>(m.bevyId) * chunksPerSegment + nChunks;
        if (endChunk > maxEndChunk) maxEndChunk = endChunk;

        bevies[m.bevyId] = std::move(seg);
    }

    if (logicalSize == 0) {
        logicalSize = maxEndChunk * chunkSize;
    }
    return std::make_unique<Aff4ImageStreamSource>(
        path, logicalSize, chunkSize, chunksPerSegment, comp, std::move(bevies));
}

std::unique_ptr<ByteSource> openSubjectFromGraph(
    const std::string& path,
    std::ifstream& f,
    uint64_t fileSize,
    std::vector<ZipEntry>& entries,
    const TurtleGraph& graph,
    const std::string& subjectUrn,
    const std::string& volumeUrn,
    int depth,
    std::string& errOut);

std::unique_ptr<ByteSource> openMapFromGraph(
    const std::string& path,
    std::ifstream& f,
    uint64_t fileSize,
    std::vector<ZipEntry>& entries,
    const TurtleGraph& graph,
    const TurtleSubject& subj,
    const std::string& volumeUrn,
    int depth,
    std::string& errOut) {

    if (depth > 4) {
        errOut = "AFF4 Map nesting depth exceeded";
        return nullptr;
    }

    ZipEntry* mapEntry = nullptr;
    ZipEntry* idxEntry = nullptr;
    for (auto& ze : entries) {
        if (ze.name.size() > 4 && ze.name.compare(ze.name.size() - 4, 4, "/map") == 0) {
            const std::string base = ze.name.substr(0, ze.name.size() - 4);
            if (urnMatchesMemberBase(subj.urn, base, volumeUrn)) mapEntry = &ze;
        } else if (ze.name.size() > 4 && ze.name.compare(ze.name.size() - 4, 4, "/idx") == 0) {
            const std::string base = ze.name.substr(0, ze.name.size() - 4);
            if (urnMatchesMemberBase(subj.urn, base, volumeUrn)) idxEntry = &ze;
        }
    }
    if (!mapEntry || !idxEntry) {
        errOut = "AFF4 Map missing /map or /idx members: " + subj.urn;
        return nullptr;
    }

    std::vector<uint8_t> mapBytes, idxBytes;
    if (!readZipEntryBytes(f, fileSize, *mapEntry, mapBytes) ||
        !readZipEntryBytes(f, fileSize, *idxEntry, idxBytes)) {
        errOut = "failed reading AFF4 Map /map or /idx";
        return nullptr;
    }
    if ((mapBytes.size() % 28u) != 0) {
        errOut = "AFF4 Map /map size is not a multiple of 28 bytes";
        return nullptr;
    }

    // Parse newline-separated target URN list from /idx.
    std::vector<std::string> targetUrns;
    {
        const std::string txt(reinterpret_cast<const char*>(idxBytes.data()), idxBytes.size());
        size_t start = 0;
        while (start < txt.size()) {
            size_t nl = txt.find('\n', start);
            if (nl == std::string::npos) nl = txt.size();
            std::string line = txt.substr(start, nl - start);
            while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) {
                line.pop_back();
            }
            size_t lead = 0;
            while (lead < line.size() && (line[lead] == ' ' || line[lead] == '\t')) ++lead;
            if (lead > 0) line.erase(0, lead);
            if (line.size() >= 2 && line.front() == '<' && line.back() == '>') {
                line = line.substr(1, line.size() - 2);
            }
            if (!line.empty()) targetUrns.push_back(std::move(line));
            start = (nl < txt.size()) ? nl + 1 : txt.size();
        }
    }

    // Resolve each target URN.
    std::vector<MapTarget> targets;
    targets.reserve(targetUrns.size());
    for (const std::string& turn : targetUrns) {
        MapTarget mt;
        if (isSymbolicZeroUrn(turn)) {
            mt.kind = MapTargetKind::Zero;
        } else if (isSymbolicUnknownUrn(turn)) {
            mt.kind = MapTargetKind::UnknownData;
        } else {
            mt.kind = MapTargetKind::Stream;
            mt.stream = openSubjectFromGraph(
                path, f, fileSize, entries, graph, turn, volumeUrn, depth + 1, errOut);
            if (!mt.stream) return nullptr;
        }
        targets.push_back(std::move(mt));
    }

    // Parse 28-byte packed binary MapPoints: {u64 mapped_offset, u64 length,
    // u64 target_offset, u32 target_id}.
    const size_t nPoints = mapBytes.size() / 28u;
    std::vector<MapPoint> points;
    points.reserve(nPoints);
    uint64_t inferredSize = 0;
    for (size_t i = 0; i < nPoints; ++i) {
        const uint8_t* p = mapBytes.data() + i * 28u;
        MapPoint mp;
        mp.mappedOffset = rdLe64(p + 0);
        mp.length = rdLe64(p + 8);
        mp.targetOffset = rdLe64(p + 16);
        mp.targetId = rdLe32(p + 24);
        if (mp.length == 0) continue;
        if (mp.targetId >= targets.size()) {
            errOut = "AFF4 Map point target_id out of range";
            return nullptr;
        }
        if (mp.mappedOffset > UINT64_MAX - mp.length ||
            mp.targetOffset > UINT64_MAX - mp.length) {
            errOut = "AFF4 Map point offset overflow";
            return nullptr;
        }
        const uint64_t endOff = mp.mappedOffset + mp.length;
        if (endOff > inferredSize) inferredSize = endOff;
        points.push_back(mp);
    }

    std::stable_sort(points.begin(), points.end(),
                     [](const MapPoint& a, const MapPoint& b) {
                         return a.mappedOffset < b.mappedOffset;
                     });

    uint64_t logicalSize = 0;
    getSubjectPropU64(subj, "size", logicalSize);
    if (logicalSize == 0) logicalSize = inferredSize;
    if (logicalSize == 0) {
        errOut = "AFF4 Map has zero logical size";
        return nullptr;
    }
    return std::make_unique<Aff4MapByteSource>(
        logicalSize, std::move(points), std::move(targets));
}

std::unique_ptr<ByteSource> openSubjectFromGraph(
    const std::string& path,
    std::ifstream& f,
    uint64_t fileSize,
    std::vector<ZipEntry>& entries,
    const TurtleGraph& graph,
    const std::string& subjectUrn,
    const std::string& volumeUrn,
    int depth,
    std::string& errOut) {

    const auto it = graph.subjects.find(subjectUrn);
    if (it == graph.subjects.end()) {
        errOut = "AFF4 subject not found in information.turtle: " + subjectUrn;
        return nullptr;
    }
    const TurtleSubject& subj = it->second;
    if (subjectHasAff4Type(subj, "Map")) {
        return openMapFromGraph(path, f, fileSize, entries, graph, subj, volumeUrn, depth, errOut);
    }
    return openImageStreamFromGraph(path, f, fileSize, entries, subj, volumeUrn, errOut);
}

// ===========================================================================
// Streaming Multi-Bevy Zip64 AFF4 Writer (O(1) RAM per chunk)
// ===========================================================================

struct WrittenZipEntry {
    std::string name;
    uint32_t crc32 = 0;
    uint64_t compSize = 0;
    uint64_t uncompSize = 0;
    uint64_t localOff = 0;
};

std::string escapeTurtleString(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '\\') out += "\\\\";
        else if (c == '"') out += "\\\"";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else out.push_back(c);
    }
    return out;
}

bool writeLocalHeader(std::fstream& f,
                      const std::string& name,
                      uint32_t crc,
                      uint64_t compSize,
                      uint64_t uncompSize,
                      bool withZip64Extra) {
    uint8_t lh[30]{};
    wrLe32(lh + 0, 0x04034B50u);
    wrLe16(lh + 4, withZip64Extra ? 45u : 20u);
    wrLe16(lh + 8, 0u); // Stored
    wrLe32(lh + 14, crc);
    wrLe32(lh + 18, withZip64Extra ? 0xFFFFFFFFu : static_cast<uint32_t>(compSize));
    wrLe32(lh + 22, withZip64Extra ? 0xFFFFFFFFu : static_cast<uint32_t>(uncompSize));
    wrLe16(lh + 26, static_cast<uint16_t>(name.size()));
    wrLe16(lh + 28, withZip64Extra ? 20u : 0u);
    f.write(reinterpret_cast<const char*>(lh), 30);
    f.write(name.data(), static_cast<std::streamsize>(name.size()));
    if (withZip64Extra) {
        uint8_t z64[20]{};
        wrLe16(z64 + 0, 0x0001u);
        wrLe16(z64 + 2, 16u);
        wrLe64(z64 + 4, uncompSize);
        wrLe64(z64 + 12, compSize);
        f.write(reinterpret_cast<const char*>(z64), 20);
    }
    return f.good();
}

bool writeSmallStoredEntry(std::fstream& f,
                           uint64_t& cursor,
                           const std::string& name,
                           const uint8_t* data,
                           size_t len,
                           std::vector<WrittenZipEntry>& cdEntries) {
    const uint64_t localOff = cursor;
    const uint32_t crc =
        len > 0 ? static_cast<uint32_t>(::crc32(0L, data, static_cast<uInt>(len))) : 0u;
    const bool z64 = (len >= 0xFFFFFFFFull);
    if (!writeLocalHeader(f, name, crc, len, len, z64)) return false;
    if (len > 0) {
        f.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));
        if (!f.good()) return false;
    }
    cursor += 30ull + name.size() + (z64 ? 20ull : 0ull) + len;
    cdEntries.push_back({name, crc, len, len, localOff});
    return true;
}

bool finalizeZipArchive(std::fstream& f,
                        uint64_t& cursor,
                        const std::vector<WrittenZipEntry>& cdEntries) {
    const uint64_t cdStart = cursor;
    bool anyEntryZip64 = false;

    for (const auto& it : cdEntries) {
        const bool needUncomp64 = (it.uncompSize >= 0xFFFFFFFFull);
        const bool needComp64 = (it.compSize >= 0xFFFFFFFFull);
        const bool needOff64 = (it.localOff >= 0xFFFFFFFFull);
        const bool hasZ64 = (needUncomp64 || needComp64 || needOff64);
        if (hasZ64) anyEntryZip64 = true;

        std::vector<uint8_t> extra;
        if (hasZ64) {
            const uint16_t payloadLen =
                static_cast<uint16_t>((needUncomp64 ? 8 : 0) +
                                      (needComp64 ? 8 : 0) +
                                      (needOff64 ? 8 : 0));
            extra.resize(4u + payloadLen);
            wrLe16(extra.data() + 0, 0x0001u);
            wrLe16(extra.data() + 2, payloadLen);
            size_t ep = 4u;
            if (needUncomp64) { wrLe64(extra.data() + ep, it.uncompSize); ep += 8u; }
            if (needComp64) { wrLe64(extra.data() + ep, it.compSize); ep += 8u; }
            if (needOff64) { wrLe64(extra.data() + ep, it.localOff); ep += 8u; }
        }

        uint8_t ch[46]{};
        wrLe32(ch + 0, 0x02014B50u);
        wrLe16(ch + 4, hasZ64 ? 45u : 20u);
        wrLe16(ch + 6, hasZ64 ? 45u : 20u);
        wrLe16(ch + 10, 0u); // Stored
        wrLe32(ch + 16, it.crc32);
        wrLe32(ch + 20, needComp64 ? 0xFFFFFFFFu : static_cast<uint32_t>(it.compSize));
        wrLe32(ch + 24, needUncomp64 ? 0xFFFFFFFFu : static_cast<uint32_t>(it.uncompSize));
        wrLe16(ch + 28, static_cast<uint16_t>(it.name.size()));
        wrLe16(ch + 30, static_cast<uint16_t>(extra.size()));
        wrLe32(ch + 42, needOff64 ? 0xFFFFFFFFu : static_cast<uint32_t>(it.localOff));
        f.write(reinterpret_cast<const char*>(ch), 46);
        f.write(it.name.data(), static_cast<std::streamsize>(it.name.size()));
        if (!extra.empty()) {
            f.write(reinterpret_cast<const char*>(extra.data()),
                    static_cast<std::streamsize>(extra.size()));
        }
        cursor += 46ull + it.name.size() + extra.size();
    }

    const uint64_t cdSize = cursor - cdStart;
    const uint64_t nEntries = cdEntries.size();
    const bool needZip64Eocd = anyEntryZip64 ||
                               nEntries >= 0xFFFFull ||
                               cdSize >= 0xFFFFFFFFull ||
                               cdStart >= 0xFFFFFFFFull;

    if (needZip64Eocd) {
        const uint64_t z64EocdOff = cursor;
        uint8_t z64[56]{};
        wrLe32(z64 + 0, 0x06064B50u);
        wrLe64(z64 + 4, 44ull);
        wrLe16(z64 + 12, 45u);
        wrLe16(z64 + 14, 45u);
        wrLe64(z64 + 24, nEntries);
        wrLe64(z64 + 32, nEntries);
        wrLe64(z64 + 40, cdSize);
        wrLe64(z64 + 48, cdStart);
        f.write(reinterpret_cast<const char*>(z64), 56);
        cursor += 56ull;

        uint8_t loc[20]{};
        wrLe32(loc + 0, 0x07064B50u);
        wrLe32(loc + 4, 0u);
        wrLe64(loc + 8, z64EocdOff);
        wrLe32(loc + 16, 1u);
        f.write(reinterpret_cast<const char*>(loc), 20);
        cursor += 20ull;
    }

    uint8_t eocd[22]{};
    wrLe32(eocd + 0, 0x06054B50u);
    wrLe16(eocd + 8, nEntries >= 0xFFFFull ? 0xFFFFu : static_cast<uint16_t>(nEntries));
    wrLe16(eocd + 10, nEntries >= 0xFFFFull ? 0xFFFFu : static_cast<uint16_t>(nEntries));
    wrLe32(eocd + 12, cdSize >= 0xFFFFFFFFull ? 0xFFFFFFFFu : static_cast<uint32_t>(cdSize));
    wrLe32(eocd + 16, cdStart >= 0xFFFFFFFFull ? 0xFFFFFFFFu : static_cast<uint32_t>(cdStart));
    f.write(reinterpret_cast<const char*>(eocd), 22);
    f.flush();
    return f.good();
}

bool writeAff4ImageStream(uint64_t totalSize,
                          const std::function<bool(uint64_t, uint32_t, uint8_t*)>& readFn,
                          const std::string& destPath,
                          const std::string& caseName,
                          std::string& errOut,
                          uint32_t chunkSize,
                          uint32_t chunksPerSegment) {
    if (totalSize == 0 || destPath.empty()) {
        errOut = "invalid AFF4 writer arguments";
        return false;
    }
    if (chunkSize == 0 || chunkSize > (4u << 20)) chunkSize = 32768u;
    if (chunksPerSegment == 0) chunksPerSegment = 1024u;

    std::fstream f(utf8Path(destPath),
                   std::ios::binary | std::ios::in | std::ios::out | std::ios::trunc);
    if (!f.is_open()) {
        errOut = "cannot create AFF4 output file";
        return false;
    }

    const std::string streamUrn = "aff4://byteback-image-0001";
    const std::string memberPrefix = "aff4%3A%2F%2Fbyteback-image-0001";
    const uint64_t totalChunks = (totalSize + chunkSize - 1ull) / chunkSize;
    const uint64_t numBevies = (totalChunks + chunksPerSegment - 1ull) / chunksPerSegment;

    const std::string turtle =
        "@prefix aff4: <http://aff4.org/Schema#> .\n"
        "@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .\n\n"
        "<" + streamUrn + ">\n"
        "  a aff4:ImageStream ;\n"
        "  aff4:size " + std::to_string(totalSize) + " ;\n"
        "  aff4:chunkSize " + std::to_string(chunkSize) + " ;\n"
        "  aff4:chunksPerSegment " + std::to_string(chunksPerSegment) + " ;\n"
        "  aff4:compressionMethod <https://www.ietf.org/rfc/rfc1950.txt> ;\n"
        "  aff4:caseName \"" + escapeTurtleString(caseName) + "\" .\n";

    uint64_t cursor = 0;
    std::vector<WrittenZipEntry> cdEntries;
    cdEntries.reserve(static_cast<size_t>(std::min<uint64_t>(numBevies * 2 + 1, 100000ull)));

    if (!writeSmallStoredEntry(
            f, cursor, "information.turtle",
            reinterpret_cast<const uint8_t*>(turtle.data()), turtle.size(), cdEntries)) {
        errOut = "failed writing AFF4 information.turtle";
        return false;
    }

    // Reusable O(1) buffers: 1 plaintext chunk + 1 compressed chunk + 1 bevy index.
    std::vector<uint8_t> plainBuf(chunkSize);
    std::vector<uint8_t> compBuf(static_cast<size_t>(::compressBound(static_cast<uLong>(chunkSize))));
    std::vector<uint8_t> indexBuf;

    for (uint64_t bevyId = 0; bevyId < numBevies; ++bevyId) {
        char segIdBuf[16];
        std::snprintf(segIdBuf, sizeof(segIdBuf), "%08llu",
                      static_cast<unsigned long long>(bevyId));
        const std::string bevyName = memberPrefix + "/" + segIdBuf;
        const std::string indexName = bevyName + ".index";

        const uint64_t chunkBase = bevyId * chunksPerSegment;
        const uint64_t chunksInBevy =
            std::min<uint64_t>(chunksPerSegment, totalChunks - chunkBase);
        const bool reserveLfhZip64 =
            (chunksInBevy * static_cast<uint64_t>(chunkSize)) >= 0xFFFFFFFFull;

        const uint64_t localOff = cursor;
        if (!writeLocalHeader(f, bevyName, 0u, 0ull, 0ull, reserveLfhZip64)) {
            errOut = "failed writing AFF4 bevy local header";
            return false;
        }
        cursor += 30ull + bevyName.size() + (reserveLfhZip64 ? 20ull : 0ull);

        uLong bevyCrc = ::crc32(0L, Z_NULL, 0);
        uint64_t bevyBytes = 0;
        indexBuf.clear();
        indexBuf.reserve(static_cast<size_t>(chunksInBevy) * 12u);

        for (uint64_t localIdx = 0; localIdx < chunksInBevy; ++localIdx) {
            const uint64_t srcOff = (chunkBase + localIdx) * chunkSize;
            const uint32_t clen =
                static_cast<uint32_t>(std::min<uint64_t>(chunkSize, totalSize - srcOff));
            if (!readFn(srcOff, clen, plainBuf.data())) {
                errOut = "failed reading source chunk for AFF4 container";
                return false;
            }

            const uint8_t* outPtr = plainBuf.data();
            uint32_t outLen = clen;
            uLongf compLen = static_cast<uLongf>(compBuf.size());
            if (::compress2(compBuf.data(), &compLen, plainBuf.data(),
                            static_cast<uLong>(clen), Z_DEFAULT_COMPRESSION) == Z_OK &&
                compLen < clen) {
                outPtr = compBuf.data();
                outLen = static_cast<uint32_t>(compLen);
            }

            bevyCrc = ::crc32(bevyCrc, outPtr, static_cast<uInt>(outLen));
            f.write(reinterpret_cast<const char*>(outPtr), static_cast<std::streamsize>(outLen));
            if (!f.good()) {
                errOut = "failed writing AFF4 bevy chunk data";
                return false;
            }

            uint8_t rec[12]{};
            wrLe64(rec + 0, bevyBytes);
            wrLe32(rec + 8, outLen);
            indexBuf.insert(indexBuf.end(), rec, rec + 12);
            bevyBytes += outLen;
        }

        cursor += bevyBytes;

        // Patch finalized CRC32 and byte length back into the bevy local header.
        f.seekp(static_cast<std::streamoff>(localOff), std::ios::beg);
        if (!writeLocalHeader(f, bevyName, static_cast<uint32_t>(bevyCrc),
                              bevyBytes, bevyBytes, reserveLfhZip64)) {
            errOut = "failed patching AFF4 bevy local header";
            return false;
        }
        f.seekp(static_cast<std::streamoff>(cursor), std::ios::beg);
        if (!f.good()) {
            errOut = "failed seeking past AFF4 bevy data";
            return false;
        }
        cdEntries.push_back(
            {bevyName, static_cast<uint32_t>(bevyCrc), bevyBytes, bevyBytes, localOff});

        if (!writeSmallStoredEntry(f, cursor, indexName,
                                   indexBuf.data(), indexBuf.size(), cdEntries)) {
            errOut = "failed writing AFF4 bevy .index";
            return false;
        }
    }

    if (!finalizeZipArchive(f, cursor, cdEntries)) {
        errOut = "failed writing AFF4 ZIP central directory";
        return false;
    }
    return true;
}

} // namespace

bool isAff4File(const std::string& path) {
    std::ifstream f(utf8Path(path), std::ios::binary | std::ios::ate);
    if (!f.is_open()) return false;
    const uint64_t sz = static_cast<uint64_t>(f.tellg());
    std::vector<ZipEntry> entries;
    if (!parseZipCentralDir(f, sz, entries)) return false;
    for (const auto& ze : entries) {
        if (ze.name == "information.turtle") return true;
    }
    return false;
}

std::unique_ptr<ByteSource> openAff4ByteSource(const std::string& path, std::string& errOut) {
    std::ifstream f(utf8Path(path), std::ios::binary | std::ios::ate);
    if (!f.is_open()) {
        errOut = "cannot open AFF4 file";
        return nullptr;
    }
    const uint64_t sz = static_cast<uint64_t>(f.tellg());
    std::vector<ZipEntry> entries;
    if (!parseZipCentralDir(f, sz, entries)) {
        errOut = "invalid ZIP/Zip64 central directory in AFF4 file";
        return nullptr;
    }

    ZipEntry* turtleEntry = nullptr;
    for (auto& ze : entries) {
        if (ze.name == "information.turtle") {
            turtleEntry = &ze;
            break;
        }
    }
    if (!turtleEntry) {
        errOut = "AFF4 container missing information.turtle";
        return nullptr;
    }

    std::vector<uint8_t> turtleBytes;
    if (!readZipEntryBytes(f, sz, *turtleEntry, turtleBytes)) {
        errOut = "failed reading AFF4 information.turtle";
        return nullptr;
    }
    const std::string turtle(reinterpret_cast<const char*>(turtleBytes.data()),
                             turtleBytes.size());
    const TurtleGraph graph = parseTurtle(turtle);
    if (graph.subjectOrder.empty()) {
        errOut = "AFF4 information.turtle contains no valid RDF subjects";
        return nullptr;
    }

    // Identify volume URN if declared (for volume-relative ZIP member names).
    std::string volumeUrn;
    for (const auto& urn : graph.subjectOrder) {
        const auto& s = graph.subjects.at(urn);
        if (subjectHasAff4Type(s, "ZipVolume")) {
            volumeUrn = urn;
            break;
        }
    }

    // Select primary image subject in priority order:
    //  1. Subject referenced by aff4:dataStream on an aff4:DiskImage / aff4:Image
    //  2. Any aff4:Map subject
    //  3. Any aff4:ImageStream subject
    std::string chosenUrn;
    for (const auto& urn : graph.subjectOrder) {
        const auto& s = graph.subjects.at(urn);
        if (subjectHasAff4Type(s, "DiskImage") || subjectHasAff4Type(s, "Image")) {
            std::string ds;
            if (getSubjectPropStr(s, "dataStream", ds) && graph.subjects.count(ds)) {
                chosenUrn = ds;
                break;
            }
        }
    }
    if (chosenUrn.empty()) {
        for (const auto& urn : graph.subjectOrder) {
            if (subjectHasAff4Type(graph.subjects.at(urn), "Map")) {
                chosenUrn = urn;
                break;
            }
        }
    }
    if (chosenUrn.empty()) {
        std::string firstStreamUrn;
        for (const auto& urn : graph.subjectOrder) {
            if (!subjectHasAff4Type(graph.subjects.at(urn), "ImageStream")) continue;
            if (firstStreamUrn.empty()) firstStreamUrn = urn;
            bool hasBevy = false;
            for (const auto& ze : entries) {
                std::string base;
                uint32_t bevyId = 0;
                if (parseBevyIndexName(ze.name, base, bevyId) &&
                    urnMatchesMemberBase(urn, base, volumeUrn)) {
                    hasBevy = true;
                    break;
                }
            }
            if (hasBevy) {
                chosenUrn = urn;
                break;
            }
        }
        if (chosenUrn.empty()) chosenUrn = firstStreamUrn;
    }
    if (chosenUrn.empty()) {
        errOut = "AFF4 information.turtle defines no aff4:Map or aff4:ImageStream";
        return nullptr;
    }

    return openSubjectFromGraph(
        path, f, sz, entries, graph, chosenUrn, volumeUrn, /*depth=*/0, errOut);
}

bool writeAff4ImageFromBuffer(const uint8_t* data, uint64_t size,
                              const std::string& destPath,
                              const std::string& caseName,
                              std::string& errOut,
                              uint32_t chunkSize,
                              uint32_t chunksPerSegment) {
    if (!data || size == 0 || destPath.empty()) {
        errOut = "invalid AFF4 writer arguments";
        return false;
    }
    return writeAff4ImageStream(
        size,
        [data](uint64_t off, uint32_t len, uint8_t* dst) {
            std::memcpy(dst, data + off, len);
            return true;
        },
        destPath, caseName, errOut, chunkSize, chunksPerSegment);
}

bool writeAff4ImageFromReader(DiskReader& reader,
                              const std::string& destPath,
                              const std::string& caseName,
                              std::string& errOut,
                              uint32_t chunkSize,
                              uint32_t chunksPerSegment) {
    const uint64_t sz = reader.getDiskSize();
    if (sz == 0) {
        errOut = "AFF4 writer source size is zero";
        return false;
    }
    return writeAff4ImageStream(
        sz,
        [&reader](uint64_t off, uint32_t len, uint8_t* dst) {
            const auto rr = reader.readBytes(off, len, dst);
            return rr.success && rr.bytesRead == len;
        },
        destPath, caseName, errOut, chunkSize, chunksPerSegment);
}

} // namespace aff4
} // namespace byteback
