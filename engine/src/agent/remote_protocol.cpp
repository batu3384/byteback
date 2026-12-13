#include "agent/remote_protocol.h"

namespace byteback {
namespace remote {

void putBe16(std::vector<uint8_t>& out, uint16_t v) {
    out.push_back(static_cast<uint8_t>(v >> 8));
    out.push_back(static_cast<uint8_t>(v));
}

void putBe32(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v >> 24));
    out.push_back(static_cast<uint8_t>(v >> 16));
    out.push_back(static_cast<uint8_t>(v >> 8));
    out.push_back(static_cast<uint8_t>(v));
}

void putBe64(std::vector<uint8_t>& out, uint64_t v) {
    putBe32(out, static_cast<uint32_t>(v >> 32));
    putBe32(out, static_cast<uint32_t>(v));
}

void encodeMessage(std::vector<uint8_t>& out, uint8_t opcode, const std::vector<uint8_t>& payload) {
    const uint32_t len = static_cast<uint32_t>(payload.size()) + 1;
    putBe32(out, len);
    out.push_back(opcode);
    out.insert(out.end(), payload.begin(), payload.end());
}

bool Cursor::u8(uint8_t& v) {
    if (pos + 1 > n) return false;
    v = p[pos];
    pos += 1;
    return true;
}

bool Cursor::u16(uint16_t& v) {
    if (pos + 2 > n) return false;
    v = static_cast<uint16_t>((p[pos] << 8) | p[pos + 1]);
    pos += 2;
    return true;
}

bool Cursor::u32(uint32_t& v) {
    if (pos + 4 > n) return false;
    v = (static_cast<uint32_t>(p[pos]) << 24) | (static_cast<uint32_t>(p[pos + 1]) << 16) |
        (static_cast<uint32_t>(p[pos + 2]) << 8) | p[pos + 3];
    pos += 4;
    return true;
}

bool Cursor::u64(uint64_t& v) {
    uint32_t hi = 0, lo = 0;
    if (!u32(hi) || !u32(lo)) return false;
    v = (static_cast<uint64_t>(hi) << 32) | lo;
    return true;
}

bool Cursor::bytes(size_t len, std::vector<uint8_t>& out) {
    if (len > n - pos) return false;
    out.assign(p + pos, p + pos + len);
    pos += len;
    return true;
}

bool Cursor::str(size_t len, std::string& out) {
    if (len > n - pos) return false;
    out.assign(reinterpret_cast<const char*>(p + pos), len);
    pos += len;
    return true;
}

void encodeDriveList(std::vector<uint8_t>& payload, const std::vector<DriveEntry>& drives) {
    putBe16(payload, static_cast<uint16_t>(drives.size()));
    for (const auto& d : drives) {
        putBe32(payload, d.index);
        putBe64(payload, d.sizeBytes);
        putBe16(payload, static_cast<uint16_t>(d.model.size()));
        payload.insert(payload.end(), d.model.begin(), d.model.end());
        putBe16(payload, static_cast<uint16_t>(d.serial.size()));
        payload.insert(payload.end(), d.serial.begin(), d.serial.end());
        uint8_t flags = 0;
        if (d.ssd) flags |= 1;
        if (d.removable) flags |= 2;
        payload.push_back(flags);
    }
}

bool decodeDriveList(Cursor& cur, std::vector<DriveEntry>& drives) {
    uint16_t count = 0;
    if (!cur.u16(count)) return false;
    drives.clear();
    for (uint16_t i = 0; i < count; ++i) {
        DriveEntry d;
        uint16_t modelLen = 0, serialLen = 0;
        uint8_t flags = 0;
        if (!cur.u32(d.index) || !cur.u64(d.sizeBytes) || !cur.u16(modelLen) ||
            !cur.str(modelLen, d.model) || !cur.u16(serialLen) || !cur.str(serialLen, d.serial) ||
            !cur.u8(flags)) {
            return false;
        }
        d.ssd = (flags & 1) != 0;
        d.removable = (flags & 2) != 0;
        drives.push_back(std::move(d));
    }
    return true;
}

} // namespace remote
} // namespace byteback
