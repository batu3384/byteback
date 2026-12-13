#include "fs/luks.h"
#include "fs/partition_scanner.h"
#include "crypto/byteback_aes.h"
#include "crypto/byteback_argon2.h"
#include "crypto/byteback_sha256.h"
#include "luks_internal.h"

#include <algorithm>
#include <cerrno>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

namespace byteback {
namespace {

constexpr char kMagic[6] = {'L', 'U', 'K', 'S', '\xba', '\xbe'};
constexpr uint64_t kBinHeaderBytes = 4096;
constexpr uint64_t kMinHeaderBytes = 0x4000;
constexpr uint64_t kMaxHeaderBytes = 0x400000;
constexpr size_t kCsumOffset = 448;
constexpr size_t kCsumBytes = 64;
constexpr uint32_t kLuks2Stripes = 4000;
constexpr uint32_t kMaxPbkdf2Iterations = 5000000;
constexpr uint32_t kMaxArgonTime = 64;
constexpr uint32_t kMaxArgonMemoryKiB = 4u * 1024u * 1024u;
constexpr uint32_t kMaxArgonCpus = 64;

uint64_t rdBe64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v = (v << 8) | p[i];
    return v;
}

void wrBe64(uint8_t* p, uint64_t v) {
    for (int i = 7; i >= 0; --i) {
        p[i] = static_cast<uint8_t>(v);
        v >>= 8;
    }
}

bool cstrField(const uint8_t* p, size_t n, const char* want) {
    const size_t w = std::strlen(want);
    if (w >= n) return false;
    return std::memcmp(p, want, w) == 0 && p[w] == 0;
}

struct JsonValue {
    enum class Type { Null, Bool, Number, String, Array, Object } type = Type::Null;
    bool boolean = false;
    double number = 0.0;
    std::string str;
    std::vector<JsonValue> array;
    std::vector<std::pair<std::string, JsonValue>> object;
};

class JsonParser {
public:
    explicit JsonParser(const std::string& text) : text_(text) {}

    bool parse(JsonValue& out) {
        skipWs();
        if (!parseValue(out, 0)) return false;
        skipWs();
        return pos_ == text_.size();
    }

private:
    const std::string& text_;
    size_t pos_ = 0;

    void skipWs() {
        while (pos_ < text_.size() &&
               (text_[pos_] == ' ' || text_[pos_] == '\t' || text_[pos_] == '\r' || text_[pos_] == '\n'))
            ++pos_;
    }

    bool consume(char c) {
        if (pos_ >= text_.size() || text_[pos_] != c) return false;
        ++pos_;
        return true;
    }

    bool parseValue(JsonValue& out, unsigned depth) {
        if (depth > 32 || pos_ >= text_.size()) return false;
        const char c = text_[pos_];
        if (c == '{') return parseObject(out, depth + 1);
        if (c == '[') return parseArray(out, depth + 1);
        if (c == '"') {
            out.type = JsonValue::Type::String;
            return parseString(out.str);
        }
        if (c == 't') {
            if (!literal("true")) return false;
            out.type = JsonValue::Type::Bool;
            out.boolean = true;
            return true;
        }
        if (c == 'f') {
            if (!literal("false")) return false;
            out.type = JsonValue::Type::Bool;
            out.boolean = false;
            return true;
        }
        if (c == 'n') {
            if (!literal("null")) return false;
            out.type = JsonValue::Type::Null;
            return true;
        }
        return parseNumber(out);
    }

    bool literal(const char* word) {
        const size_t n = std::strlen(word);
        if (text_.compare(pos_, n, word) != 0) return false;
        pos_ += n;
        return true;
    }

    bool parseString(std::string& out) {
        if (!consume('"')) return false;
        out.clear();
        while (pos_ < text_.size()) {
            const unsigned char c = static_cast<unsigned char>(text_[pos_++]);
            if (c == '"') return true;
            if (c < 0x20) return false;
            if (c != '\\') {
                out.push_back(static_cast<char>(c));
                continue;
            }
            if (pos_ >= text_.size()) return false;
            const char esc = text_[pos_++];
            switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    if (pos_ + 4 > text_.size()) return false;
                    unsigned cp = 0;
                    for (int i = 0; i < 4; ++i) {
                        const char h = text_[pos_++];
                        cp <<= 4;
                        if (h >= '0' && h <= '9') cp += static_cast<unsigned>(h - '0');
                        else if (h >= 'a' && h <= 'f') cp += static_cast<unsigned>(h - 'a' + 10);
                        else if (h >= 'A' && h <= 'F') cp += static_cast<unsigned>(h - 'A' + 10);
                        else return false;
                    }
                    if (cp < 0x80) {
                        out.push_back(static_cast<char>(cp));
                    } else if (cp < 0x800) {
                        out.push_back(static_cast<char>(0xc0 | (cp >> 6)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
                    } else {
                        out.push_back(static_cast<char>(0xe0 | (cp >> 12)));
                        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3f)));
                        out.push_back(static_cast<char>(0x80 | (cp & 0x3f)));
                    }
                    break;
                }
                default:
                    return false;
            }
        }
        return false;
    }

    bool parseNumber(JsonValue& out) {
        const size_t start = pos_;
        if (pos_ < text_.size() && text_[pos_] == '-') ++pos_;
        if (pos_ >= text_.size() || text_[pos_] < '0' || text_[pos_] > '9') return false;
        if (text_[pos_] == '0') {
            ++pos_;
        } else {
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') ++pos_;
        }
        if (pos_ < text_.size() && text_[pos_] == '.') {
            ++pos_;
            if (pos_ >= text_.size() || text_[pos_] < '0' || text_[pos_] > '9') return false;
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') ++pos_;
        }
        if (pos_ < text_.size() && (text_[pos_] == 'e' || text_[pos_] == 'E')) {
            ++pos_;
            if (pos_ < text_.size() && (text_[pos_] == '+' || text_[pos_] == '-')) ++pos_;
            if (pos_ >= text_.size() || text_[pos_] < '0' || text_[pos_] > '9') return false;
            while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') ++pos_;
        }
        errno = 0;
        const std::string token = text_.substr(start, pos_ - start);
        char* end = nullptr;
        const double v = std::strtod(token.c_str(), &end);
        if (errno != 0 || !end || *end != '\0') return false;
        out.type = JsonValue::Type::Number;
        out.number = v;
        return true;
    }

    bool parseArray(JsonValue& out, unsigned depth) {
        if (!consume('[')) return false;
        out.type = JsonValue::Type::Array;
        out.array.clear();
        skipWs();
        if (consume(']')) return true;
        while (true) {
            JsonValue item;
            skipWs();
            if (!parseValue(item, depth)) return false;
            out.array.push_back(std::move(item));
            skipWs();
            if (consume(']')) return true;
            if (!consume(',')) return false;
        }
    }

    bool parseObject(JsonValue& out, unsigned depth) {
        if (!consume('{')) return false;
        out.type = JsonValue::Type::Object;
        out.object.clear();
        skipWs();
        if (consume('}')) return true;
        while (true) {
            std::string key;
            skipWs();
            if (!parseString(key)) return false;
            skipWs();
            if (!consume(':')) return false;
            JsonValue value;
            skipWs();
            if (!parseValue(value, depth)) return false;
            out.object.emplace_back(std::move(key), std::move(value));
            skipWs();
            if (consume('}')) return true;
            if (!consume(',')) return false;
        }
    }
};

const JsonValue* member(const JsonValue& obj, const char* key) {
    if (obj.type != JsonValue::Type::Object) return nullptr;
    for (const auto& kv : obj.object) {
        if (kv.first == key) return &kv.second;
    }
    return nullptr;
}

bool stringValue(const JsonValue* v, std::string& out) {
    if (!v || v->type != JsonValue::Type::String) return false;
    out = v->str;
    return true;
}

bool u32Value(const JsonValue* v, uint32_t& out) {
    if (!v || v->type != JsonValue::Type::Number || v->number < 0 ||
        v->number > 4294967295.0 || std::floor(v->number) != v->number)
        return false;
    out = static_cast<uint32_t>(v->number);
    return true;
}

bool u64Value(const JsonValue* v, uint64_t& out) {
    if (!v) return false;
    if (v->type == JsonValue::Type::Number) {
        if (v->number < 0 || v->number > 9007199254740991.0 || std::floor(v->number) != v->number)
            return false;
        out = static_cast<uint64_t>(v->number);
        return true;
    }
    if (v->type != JsonValue::Type::String || v->str.empty() || v->str.size() > 20) return false;
    uint64_t value = 0;
    for (char c : v->str) {
        if (c < '0' || c > '9') return false;
        const unsigned digit = static_cast<unsigned>(c - '0');
        if (value > (UINT64_MAX - digit) / 10) return false;
        value = value * 10 + digit;
    }
    out = value;
    return true;
}

bool arrayHasString(const JsonValue* v, const std::string& want) {
    if (!v || v->type != JsonValue::Type::Array) return false;
    for (const auto& item : v->array) {
        if (item.type == JsonValue::Type::String && item.str == want) return true;
    }
    return false;
}

int base64Value(uint8_t c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

bool decodeBase64(const std::string& in, std::vector<uint8_t>& out) {
    out.clear();
    uint32_t acc = 0;
    unsigned bits = 0;
    bool padded = false;
    for (char ch : in) {
        if (ch == '=') {
            padded = true;
            continue;
        }
        if (padded) return false;
        const int v = base64Value(static_cast<uint8_t>(ch));
        if (v < 0) return false;
        acc = (acc << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((acc >> bits) & 0xff));
        }
    }
    return bits != 6;
}

std::string encodeBase64(const uint8_t* data, size_t len) {
    static const char* kAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    for (size_t i = 0; i < len; i += 3) {
        const uint32_t b0 = data[i];
        const uint32_t b1 = i + 1 < len ? data[i + 1] : 0;
        const uint32_t b2 = i + 2 < len ? data[i + 2] : 0;
        const uint32_t v = (b0 << 16) | (b1 << 8) | b2;
        out.push_back(kAlphabet[(v >> 18) & 63]);
        out.push_back(kAlphabet[(v >> 12) & 63]);
        out.push_back(i + 1 < len ? kAlphabet[(v >> 6) & 63] : '=');
        out.push_back(i + 2 < len ? kAlphabet[v & 63] : '=');
    }
    return out;
}

void scrub(std::vector<uint8_t>& v) {
    volatile uint8_t* p = v.data();
    for (size_t i = 0; i < v.size(); ++i) p[i] = 0;
}

bool validXtsKeySize(uint32_t n) { return n == 32 || n == 64; }

uint64_t afBytes(uint32_t keyBytes) {
    const uint64_t raw = static_cast<uint64_t>(keyBytes) * kLuks2Stripes;
    return (raw + 511) / 512 * 512;
}

struct KeyslotInfo {
    std::string name;
    uint32_t keyBytes = 0;
    uint64_t areaOffset = 0;
    uint64_t areaSize = 0;
    uint32_t areaKeyBytes = 0;
    std::string kdfType;
    std::string kdfHash;
    uint32_t iterations = 0;
    uint32_t time = 0;
    uint32_t memoryKiB = 0;
    uint32_t cpus = 0;
    std::vector<uint8_t> salt;
};

bool parseKeyslot(const std::string& name, const JsonValue& obj, KeyslotInfo& out) {
    std::string type;
    if (!stringValue(member(obj, "type"), type) || type != "luks2") return false;
    if (!u32Value(member(obj, "key_size"), out.keyBytes) || !validXtsKeySize(out.keyBytes)) return false;

    const JsonValue* af = member(obj, "af");
    std::string afType, afHash;
    uint32_t stripes = 0;
    if (!af || !stringValue(member(*af, "type"), afType) || afType != "luks1" ||
        !u32Value(member(*af, "stripes"), stripes) || stripes != kLuks2Stripes ||
        !stringValue(member(*af, "hash"), afHash) || afHash != "sha256")
        return false;

    const JsonValue* area = member(obj, "area");
    std::string areaType, encryption;
    if (!area || !stringValue(member(*area, "type"), areaType) || areaType != "raw" ||
        !u64Value(member(*area, "offset"), out.areaOffset) ||
        !u64Value(member(*area, "size"), out.areaSize) ||
        !stringValue(member(*area, "encryption"), encryption) || encryption != "aes-xts-plain64" ||
        !u32Value(member(*area, "key_size"), out.areaKeyBytes) || !validXtsKeySize(out.areaKeyBytes))
        return false;

    const JsonValue* kdf = member(obj, "kdf");
    std::string salt64;
    if (!kdf || !stringValue(member(*kdf, "type"), out.kdfType) ||
        !stringValue(member(*kdf, "salt"), salt64) || !decodeBase64(salt64, out.salt) ||
        out.salt.size() != 32)
        return false;

    if (out.kdfType == "pbkdf2") {
        if (!stringValue(member(*kdf, "hash"), out.kdfHash) || out.kdfHash != "sha256" ||
            !u32Value(member(*kdf, "iterations"), out.iterations) ||
            out.iterations == 0 || out.iterations > kMaxPbkdf2Iterations)
            return false;
    } else if (out.kdfType == "argon2i" || out.kdfType == "argon2id") {
        if (!u32Value(member(*kdf, "time"), out.time) || out.time == 0 || out.time > kMaxArgonTime ||
            !u32Value(member(*kdf, "memory"), out.memoryKiB) || out.memoryKiB == 0 ||
            out.memoryKiB > kMaxArgonMemoryKiB ||
            !u32Value(member(*kdf, "cpus"), out.cpus) || out.cpus == 0 || out.cpus > kMaxArgonCpus)
            return false;
    } else {
        return false;
    }

    out.name = name;
    return true;
}

bool deriveKeyslotKey(const KeyslotInfo& slot, const std::string& password, std::vector<uint8_t>& out) {
    out.assign(slot.areaKeyBytes, 0);
    const uint8_t* pwd = reinterpret_cast<const uint8_t*>(password.data());
    if (slot.kdfType == "pbkdf2") {
        crypto::pbkdf2HmacSha256(pwd, password.size(), slot.salt.data(), slot.salt.size(),
                                 slot.iterations, out.data(), out.size());
        return true;
    }
    return crypto::argon2Kdf(pwd, password.size(), slot.salt.data(), slot.salt.size(),
                             slot.time, slot.memoryKiB, slot.cpus,
                             out.data(), out.size(), slot.kdfType == "argon2id");
}

bool decryptKeyslot(DiskReader& reader, uint64_t volumeOffsetBytes, const KeyslotInfo& slot,
                    const std::string& password, std::vector<uint8_t>& volumeKey) {
    const uint64_t afLen = afBytes(slot.keyBytes);
    if (slot.areaSize < afLen || afLen > UINT32_MAX) return false;
    if (slot.areaOffset > UINT64_MAX - volumeOffsetBytes) return false;

    std::vector<uint8_t> areaKey;
    if (!deriveKeyslotKey(slot, password, areaKey)) return false;

    std::vector<uint8_t> af(static_cast<size_t>(afLen), 0);
    const uint64_t absoluteArea = volumeOffsetBytes + slot.areaOffset;
    bool ok = readComplete(reader.readBytes(absoluteArea, static_cast<uint32_t>(af.size()), af.data()),
                           static_cast<uint32_t>(af.size()));
    if (ok) {
        for (uint64_t i = 0; i < afLen / 512; ++i)
            luksdetail::xtsSector(areaKey.data(), areaKey.size(), i, af.data() + i * 512, false);
        volumeKey.assign(slot.keyBytes, 0);
        luksdetail::afMerge(af.data(), volumeKey.data(), slot.keyBytes, kLuks2Stripes);
    }
    scrub(areaKey);
    scrub(af);
    return ok;
}

bool digestMatches(const JsonValue& digests, const std::string& keyslotName,
                   const std::vector<uint8_t>& candidate, std::string& segmentName) {
    if (digests.type != JsonValue::Type::Object) return false;
    for (const auto& digestEntry : digests.object) {
        const JsonValue& d = digestEntry.second;
        std::string type, hash, salt64, digest64;
        uint32_t iterations = 0;
        if (!stringValue(member(d, "type"), type) || type != "pbkdf2" ||
            !stringValue(member(d, "hash"), hash) || hash != "sha256" ||
            !arrayHasString(member(d, "keyslots"), keyslotName) ||
            !u32Value(member(d, "iterations"), iterations) || iterations == 0 ||
            iterations > kMaxPbkdf2Iterations ||
            !stringValue(member(d, "salt"), salt64) ||
            !stringValue(member(d, "digest"), digest64))
            continue;

        const JsonValue* segments = member(d, "segments");
        if (!segments || segments->type != JsonValue::Type::Array || segments->array.empty() ||
            segments->array[0].type != JsonValue::Type::String)
            continue;

        std::vector<uint8_t> salt, expected;
        if (!decodeBase64(salt64, salt) || !decodeBase64(digest64, expected) ||
            salt.empty() || expected.empty() || expected.size() > 64)
            continue;
        std::vector<uint8_t> actual(expected.size(), 0);
        crypto::pbkdf2HmacSha256(candidate.data(), candidate.size(), salt.data(), salt.size(),
                                 iterations, actual.data(), actual.size());
        uint8_t diff = 0;
        for (size_t i = 0; i < expected.size(); ++i)
            diff |= static_cast<uint8_t>(actual[i] ^ expected[i]);
        scrub(actual);
        if (diff == 0) {
            segmentName = segments->array[0].str;
            return true;
        }
    }
    return false;
}

bool parseSegment(const JsonValue& segments, const std::string& name, uint64_t& offset,
                  uint32_t& sectorSize) {
    const JsonValue* segment = nullptr;
    if (segments.type == JsonValue::Type::Object) {
        for (const auto& kv : segments.object) {
            if (kv.first == name) segment = &kv.second;
        }
    }
    if (!segment) return false;
    std::string type, encryption, ivTweakText;
    uint64_t ivTweak = 0;
    if (!stringValue(member(*segment, "type"), type) || type != "crypt" ||
        !u64Value(member(*segment, "offset"), offset) ||
        !stringValue(member(*segment, "encryption"), encryption) || encryption != "aes-xts-plain64" ||
        !u32Value(member(*segment, "sector_size"), sectorSize) ||
        (sectorSize != 512 && sectorSize != 1024 && sectorSize != 2048 && sectorSize != 4096) ||
        !u64Value(member(*segment, "iv_tweak"), ivTweak) || ivTweak != 0)
        return false;
    return true;
}

bool extractJsonText(const std::vector<uint8_t>& header, std::string& json) {
    if (header.size() <= kBinHeaderBytes) return false;
    const uint8_t* begin = header.data() + kBinHeaderBytes;
    const size_t area = header.size() - static_cast<size_t>(kBinHeaderBytes);
    size_t len = 0;
    while (len < area && begin[len] != 0) ++len;
    if (len == area || len == 0) return false;
    for (size_t i = len; i < area; ++i) {
        if (begin[i] != 0) return false;
    }
    json.assign(reinterpret_cast<const char*>(begin), len);
    return true;
}

bool validHeaderChecksum(const std::vector<uint8_t>& header) {
    if (header.size() < kMinHeaderBytes) return false;
    std::vector<uint8_t> binary(header.begin(), header.begin() + kBinHeaderBytes);
    std::memset(binary.data() + kCsumOffset, 0, kCsumBytes);
    crypto::Sha256 sha;
    sha.update(binary.data(), binary.size());
    sha.update(header.data() + kBinHeaderBytes, header.size() - static_cast<size_t>(kBinHeaderBytes));
    uint8_t actual[32];
    sha.final(actual);
    const bool ok = std::memcmp(actual, header.data() + kCsumOffset, sizeof(actual)) == 0;
    volatile uint8_t* p = actual;
    for (size_t i = 0; i < sizeof(actual); ++i) p[i] = 0;
    return ok;
}

LuksUnlockResult unlockLuks2At(DiskReader& reader, const std::string& passwordUtf8,
                               uint64_t volumeOffsetBytes) {
    LuksUnlockResult result;
    std::vector<uint8_t> binary(kBinHeaderBytes, 0);
    if (!readComplete(reader.readBytes(volumeOffsetBytes, static_cast<uint32_t>(binary.size()), binary.data()),
                      static_cast<uint32_t>(binary.size())) ||
        !looksLikeLuks2(binary.data(), binary.size())) {
        result.error = "not LUKS2";
        return result;
    }

    const uint64_t hdrSize = rdBe64(binary.data() + 8);
    const uint64_t hdrOffset = rdBe64(binary.data() + 256);
    if (hdrSize < kMinHeaderBytes || hdrSize > kMaxHeaderBytes || hdrSize % 4096 != 0 ||
        hdrOffset != 0 || hdrSize > UINT32_MAX) {
        result.error = "invalid LUKS2 header";
        return result;
    }
    if (!cstrField(binary.data() + 72, 32, "sha256")) {
        result.error = "unsupported LUKS2 header checksum";
        return result;
    }

    std::vector<uint8_t> header(static_cast<size_t>(hdrSize), 0);
    if (!readComplete(reader.readBytes(volumeOffsetBytes, static_cast<uint32_t>(header.size()), header.data()),
                      static_cast<uint32_t>(header.size()))) {
        result.error = "cannot read LUKS2 header";
        return result;
    }
    if (!validHeaderChecksum(header)) {
        result.error = "LUKS2 header checksum mismatch";
        return result;
    }

    std::string jsonText;
    if (!extractJsonText(header, jsonText)) {
        result.error = "invalid LUKS2 JSON area";
        return result;
    }
    JsonValue root;
    if (!JsonParser(jsonText).parse(root) || root.type != JsonValue::Type::Object) {
        result.error = "invalid LUKS2 JSON metadata";
        return result;
    }
    const JsonValue* keyslots = member(root, "keyslots");
    const JsonValue* digests = member(root, "digests");
    const JsonValue* segments = member(root, "segments");
    if (!keyslots || keyslots->type != JsonValue::Type::Object || !digests || !segments) {
        result.error = "incomplete LUKS2 metadata";
        return result;
    }

    for (const auto& entry : keyslots->object) {
        KeyslotInfo slot;
        if (!parseKeyslot(entry.first, entry.second, slot)) continue;
        std::vector<uint8_t> candidate;
        if (!decryptKeyslot(reader, volumeOffsetBytes, slot, passwordUtf8, candidate)) continue;
        std::string segmentName;
        const bool matched = digestMatches(*digests, slot.name, candidate, segmentName);
        if (!matched) {
            scrub(candidate);
            continue;
        }
        uint64_t segmentOffset = 0;
        uint32_t sectorSize = 0;
        if (!parseSegment(*segments, segmentName, segmentOffset, sectorSize) ||
            segmentOffset > UINT64_MAX - volumeOffsetBytes) {
            scrub(candidate);
            continue;
        }
        result.success = true;
        result.masterKey = std::move(candidate);
        result.payloadOffsetBytes = volumeOffsetBytes + segmentOffset;
        result.sectorSize = sectorSize;
        return result;
    }

    result.error = "LUKS2 passphrase did not open a supported keyslot";
    return result;
}

} // namespace

bool looksLikeLuks2(const uint8_t* p, size_t n) {
    return p && n >= 8 && std::memcmp(p, kMagic, 6) == 0 && luksdetail::rdBe16(p + 6) == 2;
}

LuksUnlockResult unlockLuks2WithPassword(DiskReader& reader, const std::string& passwordUtf8,
                                         uint64_t volumeOffsetBytes) {
    LuksUnlockResult result = unlockLuks2At(reader, passwordUtf8, volumeOffsetBytes);
    if (result.success || volumeOffsetBytes != 0 || result.error != "not LUKS2") return result;

    PartitionScanner ps(&reader);
    auto gpt = ps.parseGPT();
    auto mbr = ps.parseMBR();
    auto apm = ps.parseAPM();
    const auto& parts = !gpt.empty() ? gpt : (!mbr.empty() ? mbr : apm);
    const uint32_t ss = reader.getSectorSize() ? reader.getSectorSize() : 512;
    for (const auto& p : parts) {
        if (p.startSector == 0 || p.sizeInSectors == 0) continue;
        auto unlocked = unlockLuks2At(reader, passwordUtf8,
                                      static_cast<uint64_t>(p.startSector) * ss);
        if (unlocked.success) return unlocked;
    }
    return result;
}

std::vector<uint8_t> wrapLuks2(const std::vector<uint8_t>& payload, const std::string& passwordUtf8,
                               bool argon2id, uint32_t sectorSize) {
    constexpr uint64_t hdrSize = kMinHeaderBytes;
    constexpr uint64_t keyslotStart = 2 * hdrSize;
    constexpr uint32_t keyBytes = 64;
    constexpr uint32_t timeCost = 3;
    constexpr uint32_t memoryKiB = 32;
    constexpr uint32_t cpus = 4;
    constexpr uint32_t digestIterations = 1000;
    const uint64_t afLen = afBytes(keyBytes);
    const uint64_t areaSize = (afLen + 4095) / 4096 * 4096;
    const uint64_t payloadOffset = keyslotStart + areaSize;
    if (sectorSize != 512 && sectorSize != 1024 && sectorSize != 2048 && sectorSize != 4096) return {};
    const uint32_t payloadBytes = static_cast<uint32_t>((static_cast<uint64_t>(payload.size()) + sectorSize - 1) / sectorSize * sectorSize);
    if (payloadOffset > UINT32_MAX || payloadBytes > UINT32_MAX - payloadOffset) return {};

    std::vector<uint8_t> img(static_cast<size_t>(payloadOffset) + payloadBytes, 0);
    std::vector<uint8_t> masterKey(keyBytes);
    for (uint32_t i = 0; i < keyBytes; ++i) masterKey[i] = static_cast<uint8_t>(0xA0 + i);

    std::vector<uint8_t> slotSalt(32), digestSalt(32);
    for (size_t i = 0; i < 32; ++i) {
        slotSalt[i] = static_cast<uint8_t>(0x30 + i);
        digestSalt[i] = static_cast<uint8_t>(0x60 + i);
    }

    std::vector<uint8_t> areaKey(keyBytes);
    const uint8_t* pwd = reinterpret_cast<const uint8_t*>(passwordUtf8.data());
    if (!crypto::argon2Kdf(pwd, passwordUtf8.size(), slotSalt.data(), slotSalt.size(),
                           timeCost, memoryKiB, cpus, areaKey.data(), areaKey.size(), argon2id))
        return {};

    std::vector<uint8_t> af(static_cast<size_t>(afLen), 0);
    luksdetail::afSplitZeros(masterKey.data(), af.data(), keyBytes, kLuks2Stripes);
    for (uint64_t i = 0; i < afLen / 512; ++i)
        luksdetail::xtsSector(areaKey.data(), areaKey.size(), i, af.data() + i * 512, true);
    std::memcpy(img.data() + keyslotStart, af.data(), af.size());
    scrub(areaKey);
    scrub(af);

    std::vector<uint8_t> digest(32);
    crypto::pbkdf2HmacSha256(masterKey.data(), masterKey.size(), digestSalt.data(), digestSalt.size(),
                             digestIterations, digest.data(), digest.size());
    const std::string slotSalt64 = encodeBase64(slotSalt.data(), slotSalt.size());
    const std::string digestSalt64 = encodeBase64(digestSalt.data(), digestSalt.size());
    const std::string digest64 = encodeBase64(digest.data(), digest.size());
    scrub(digest);

    const std::string kdfType = argon2id ? "argon2id" : "argon2i";
    const uint64_t jsonSize = hdrSize - kBinHeaderBytes;
    const uint64_t keyslotsSize = payloadOffset - 2 * hdrSize;
    std::string json;
    json += "{\"keyslots\":{\"0\":{";
    json += "\"type\":\"luks2\",\"key_size\":64,";
    json += "\"af\":{\"type\":\"luks1\",\"stripes\":4000,\"hash\":\"sha256\"},";
    json += "\"area\":{\"type\":\"raw\",\"offset\":\"" + std::to_string(keyslotStart) +
            "\",\"size\":\"" + std::to_string(areaSize) +
            "\",\"encryption\":\"aes-xts-plain64\",\"key_size\":64},";
    json += "\"kdf\":{\"type\":\"" + kdfType + "\",\"time\":3,\"memory\":32,\"cpus\":4,\"salt\":\"" +
            slotSalt64 + "\"}";
    json += "}},\"tokens\":{},";
    json += "\"segments\":{\"0\":{\"type\":\"crypt\",\"offset\":\"" + std::to_string(payloadOffset) +
            "\",\"size\":\"dynamic\",\"iv_tweak\":\"0\",\"encryption\":\"aes-xts-plain64\",\"sector_size\":" +
            std::to_string(sectorSize) + "}},";
    json += "\"digests\":{\"0\":{\"type\":\"pbkdf2\",\"keyslots\":[\"0\"],\"segments\":[\"0\"],\"hash\":\"sha256\",\"iterations\":1000,\"salt\":\"" +
            digestSalt64 + "\",\"digest\":\"" + digest64 + "\"}},";
    json += "\"config\":{\"json_size\":\"" + std::to_string(jsonSize) +
            "\",\"keyslots_size\":\"" + std::to_string(keyslotsSize) + "\"}}";
    if (json.size() + 1 > jsonSize) return {};
    std::memcpy(img.data() + kBinHeaderBytes, json.data(), json.size());

    uint8_t* h = img.data();
    std::memcpy(h, kMagic, 6);
    luksdetail::wrBe16(h + 6, 2);
    wrBe64(h + 8, hdrSize);
    wrBe64(h + 16, 1);
    std::memcpy(h + 72, "sha256", 7);
    for (size_t i = 0; i < 64; ++i) h[104 + i] = static_cast<uint8_t>(0x10 + i);
    std::memcpy(h + 168, "00000000-0000-0000-0000-000000000002", 36);

    crypto::Sha256 sha;
    sha.update(img.data(), kBinHeaderBytes);
    sha.update(img.data() + kBinHeaderBytes, static_cast<size_t>(jsonSize));
    uint8_t csum[32];
    sha.final(csum);
    std::memcpy(h + kCsumOffset, csum, sizeof(csum));
    volatile uint8_t* cp = csum;
    for (size_t i = 0; i < sizeof(csum); ++i) cp[i] = 0;

    for (uint64_t off = 0; off < payloadBytes; off += sectorSize) {
        std::vector<uint8_t> unit(sectorSize, 0);
        if (off < payload.size()) {
            const size_t n = std::min(static_cast<size_t>(sectorSize),
                                      payload.size() - static_cast<size_t>(off));
            std::memcpy(unit.data(), payload.data() + off, n);
        }
        uint8_t tweak[16] = {};
        const uint64_t tweakNumber = off / 512; // plain64 counts 512-byte sectors
        for (int i = 0; i < 8; ++i) tweak[i] = static_cast<uint8_t>(tweakNumber >> (8 * i));
        crypto::xtsAes256Crypt(masterKey.data(), tweak, unit.data(), unit.data(), unit.size(), true);
        std::memcpy(img.data() + payloadOffset + off, unit.data(), unit.size());
    }
    scrub(masterKey);
    return img;
}

} // namespace byteback
