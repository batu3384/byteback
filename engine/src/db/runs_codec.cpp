#include "db/runs_codec.h"
#include <cctype>

namespace byteback {

std::string serializeRuns(const std::vector<FileRecord::DataRun>& runs) {
    if (runs.empty()) return "";
    std::string out = "[";
    for (size_t i = 0; i < runs.size(); ++i) {
        if (i) out += ',';
        out += "[" + std::to_string(runs[i].startSector) + "," +
               std::to_string(runs[i].sectorCount);
        if (runs[i].zfsCodec > 0 || runs[i].btrfsCompression > 0 || runs[i].apfsCryptoId > 0) {
            // positional: byteCount/byteOffset must be present for the
            // codec field to land in slot 5; older rows without it decode
            // with zfsCodec=0, which is correct for every non-ZFS source.
            out += "," + std::to_string(runs[i].byteCount) + "," +
                   std::to_string(runs[i].byteOffset) + "," + std::to_string(runs[i].zfsCodec);
            if (runs[i].btrfsCompression > 0 || runs[i].apfsCryptoId > 0)
                out += "," + std::to_string(runs[i].btrfsCompression);
            if (runs[i].apfsCryptoId > 0)
                out += "," + std::to_string(runs[i].apfsCryptoId);
        } else if (runs[i].byteOffset > 0) {
            out += "," + std::to_string(runs[i].byteCount) + "," + std::to_string(runs[i].byteOffset);
        } else if (runs[i].byteCount > 0) {
            out += "," + std::to_string(runs[i].byteCount);
        }
        out += "]";
    }
    return out + "]";
}

namespace {

bool parseU64(const std::string& s, size_t pos, size_t len, uint64_t& out) {
    if (len == 0 || pos + len > s.size()) return false;
    uint64_t v = 0;
    for (size_t i = 0; i < len; ++i) {
        char c = s[pos + i];
        if (!std::isdigit(static_cast<unsigned char>(c))) return false;
        uint64_t digit = static_cast<uint64_t>(c - '0');
        if (v > (UINT64_MAX - digit) / 10) return false;
        v = v * 10 + digit;
    }
    out = v;
    return true;
}

} // namespace

std::vector<FileRecord::DataRun> deserializeRuns(const std::string& json) {
    std::vector<FileRecord::DataRun> runs;
    if (json.empty() || json.front() != '[') return runs;

    size_t i = 1;
    while (i < json.size()) {
        while (i < json.size() && (json[i] == ' ' || json[i] == ',')) ++i;
        if (i >= json.size() || json[i] != '[') break;
        ++i;

        const size_t close = json.find(']', i);
        if (close == std::string::npos) break;
        const size_t c1 = json.find(',', i);
        if (c1 == std::string::npos || c1 >= close) break;

        FileRecord::DataRun run;
        if (!parseU64(json, i, c1 - i, run.startSector)) break;
        const size_t c2 = json.find(',', c1 + 1);
        if (c2 != std::string::npos && c2 < close) {
            if (!parseU64(json, c1 + 1, c2 - c1 - 1, run.sectorCount)) break;
            const size_t c3 = json.find(',', c2 + 1);
            if (c3 != std::string::npos && c3 < close) {
                if (!parseU64(json, c2 + 1, c3 - c2 - 1, run.byteCount)) break;
                const size_t c4 = json.find(',', c3 + 1);
                if (c4 != std::string::npos && c4 < close) {
                    if (!parseU64(json, c3 + 1, c4 - c3 - 1, run.byteOffset)) break;
                    const size_t c5 = json.find(',', c4 + 1);
                    if (c5 != std::string::npos && c5 < close) {
                        uint64_t codec = 0;
                        if (!parseU64(json, c4 + 1, c5 - c4 - 1, codec)) break;
                        run.zfsCodec = static_cast<uint8_t>(codec);
                        const size_t c6 = json.find(',', c5 + 1);
                        uint64_t bcompr = 0;
                        if (c6 != std::string::npos && c6 < close) {
                            if (!parseU64(json, c5 + 1, c6 - c5 - 1, bcompr)) break;
                            run.btrfsCompression = static_cast<uint8_t>(bcompr);
                            uint64_t cryptoid = 0;
                            if (!parseU64(json, c6 + 1, close - c6 - 1, cryptoid)) break;
                            run.apfsCryptoId = cryptoid;
                        } else {
                            if (!parseU64(json, c5 + 1, close - c5 - 1, bcompr)) break;
                            run.btrfsCompression = static_cast<uint8_t>(bcompr);
                        }
                    } else {
                        uint64_t codec = 0;
                        if (!parseU64(json, c4 + 1, close - c4 - 1, codec)) break;
                        run.zfsCodec = static_cast<uint8_t>(codec);
                    }
                } else {
                    if (!parseU64(json, c3 + 1, close - c3 - 1, run.byteOffset)) break;
                }
            } else {
                if (!parseU64(json, c2 + 1, close - c2 - 1, run.byteCount)) break;
            }
        } else {
            if (!parseU64(json, c1 + 1, close - c1 - 1, run.sectorCount)) break;
        }
        if (run.sectorCount == 0) break;

        runs.push_back(run);
        i = close + 1;
    }

    while (i < json.size() && std::isspace(static_cast<unsigned char>(json[i]))) ++i;
    if (i < json.size() && json[i] != ']') runs.clear();

    return runs;
}

} // namespace byteback
