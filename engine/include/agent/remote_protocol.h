#pragma once

// byteback remote recovery agent — wire protocol v1.
//
// Transport: TLS 1.3 PSK over TCP. The pairing token printed by the agent is
// the PSK secret; identity is the fixed string "byteback-agent". The protocol
// is strictly read-only: there are NO write opcodes by design.
//
// Message framing (all integers big-endian):
//   [u32 length][u8 opcode][payload ...]
//   length covers opcode + payload, capped at kMaxMessageBytes.
//
// Synchronous request/response: the client sends one request and reads one
// response carrying the same opcode, or kOpError.

#include <cstdint>
#include <string>
#include <vector>

namespace byteback {
namespace remote {

constexpr uint8_t kOpListDrives = 0x01;
constexpr uint8_t kOpOpenReadOnly = 0x02;
constexpr uint8_t kOpReadBlock = 0x03;
constexpr uint8_t kOpGetSmart = 0x04;
constexpr uint8_t kOpError = 0x7F;

constexpr uint32_t kMaxMessageBytes = (1u << 20) + 16u; // 1 MiB payload + header slack
constexpr uint32_t kMaxReadBlockBytes = 1u << 20;
constexpr char kPskIdentity[] = "byteback-agent";

struct DriveEntry {
    uint32_t index = 0;
    uint64_t sizeBytes = 0;
    std::string model;
    std::string serial;
    bool ssd = false;
    bool removable = false;
};

// Framing helpers shared by both ends. Encode appends a full framed message
// (length prefix included) to `out`.
void encodeMessage(std::vector<uint8_t>& out, uint8_t opcode, const std::vector<uint8_t>& payload);

void putBe16(std::vector<uint8_t>& out, uint16_t v);
void putBe32(std::vector<uint8_t>& out, uint32_t v);
void putBe64(std::vector<uint8_t>& out, uint64_t v);

// Cursor-based decode; every accessor bounds-checks and returns false on
// truncation, leaving `cur` unchanged.
struct Cursor {
    const uint8_t* p = nullptr;
    size_t n = 0;
    size_t pos = 0;
    bool u8(uint8_t& v);
    bool u16(uint16_t& v);
    bool u32(uint32_t& v);
    bool u64(uint64_t& v);
    bool bytes(size_t len, std::vector<uint8_t>& out);
    bool str(size_t len, std::string& out);
};

void encodeDriveList(std::vector<uint8_t>& payload, const std::vector<DriveEntry>& drives);
bool decodeDriveList(Cursor& cur, std::vector<DriveEntry>& drives);

} // namespace remote
} // namespace byteback
