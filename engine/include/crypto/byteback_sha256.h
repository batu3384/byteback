#pragma once

#include <cstddef>
#include <cstdint>
#include <string>

namespace byteback {
namespace crypto {

class Sha256 {
public:
    Sha256();
    void update(const uint8_t* data, size_t len);
    void final(uint8_t out[32]);
    std::string finalHex();

private:
    uint32_t state_[8];
    uint8_t buf_[64];
    size_t bufLen_ = 0;
    uint64_t totalBytes_ = 0;
};

void sha256(const uint8_t* data, size_t len, uint8_t out[32]);
std::string sha256Hex(const uint8_t* data, size_t len);
void hmacSha256(const uint8_t* key, size_t keyLen, const uint8_t* data, size_t dataLen, uint8_t out[32]);
void pbkdf2HmacSha256(const uint8_t* pass, size_t passLen, const uint8_t* salt, size_t saltLen,
                      uint32_t iter, uint8_t* out, size_t outLen);

} // namespace crypto
} // namespace byteback
