#include "crypto/byteback_argon2.h"

#include "argon2/include/argon2.h"

#include <algorithm>
#include <cstring>
#include <thread>

namespace byteback {
namespace crypto {
namespace {

void scrubMem(void* p, size_t n) {
    volatile uint8_t* vp = static_cast<volatile uint8_t*>(p);
    for (size_t i = 0; i < n; ++i) vp[i] = 0;
}

} // namespace

bool argon2KdfEx(const uint8_t* password, size_t passwordLen,
                 const uint8_t* salt, size_t saltLen,
                 const uint8_t* secret, size_t secretLen,
                 const uint8_t* associatedData, size_t associatedDataLen,
                 uint32_t timeCost, uint32_t memoryKiB, uint32_t parallelism,
                 uint8_t* out, size_t outLen, bool argon2id) {
    if (!out || outLen > UINT32_MAX || passwordLen > UINT32_MAX || saltLen > UINT32_MAX ||
        secretLen > UINT32_MAX || associatedDataLen > UINT32_MAX)
        return false;
    argon2_context ctx{};
    ctx.out = out;
    ctx.outlen = static_cast<uint32_t>(outLen);
    ctx.pwd = const_cast<uint8_t*>(password);
    ctx.pwdlen = static_cast<uint32_t>(passwordLen);
    ctx.salt = const_cast<uint8_t*>(salt);
    ctx.saltlen = static_cast<uint32_t>(saltLen);
    ctx.secret = secretLen == 0 ? nullptr : const_cast<uint8_t*>(secret);
    ctx.secretlen = static_cast<uint32_t>(secretLen);
    ctx.ad = associatedDataLen == 0 ? nullptr : const_cast<uint8_t*>(associatedData);
    ctx.adlen = static_cast<uint32_t>(associatedDataLen);
    ctx.t_cost = timeCost;
    ctx.m_cost = memoryKiB;
    ctx.lanes = parallelism;
    const uint32_t hwThreads = std::max<uint32_t>(
        1u, static_cast<uint32_t>(std::thread::hardware_concurrency()));
    ctx.threads = std::min<uint32_t>(parallelism, hwThreads);
    ctx.version = ARGON2_VERSION_NUMBER;
    ctx.allocate_cbk = nullptr;
    ctx.free_cbk = nullptr;
    ctx.flags = ARGON2_DEFAULT_FLAGS;
    const int rc = argon2_ctx(&ctx, argon2id ? Argon2_id : Argon2_i);
    scrubMem(&ctx, sizeof(ctx));
    return rc == ARGON2_OK;
}

bool argon2Kdf(const uint8_t* password, size_t passwordLen,
               const uint8_t* salt, size_t saltLen,
               uint32_t timeCost, uint32_t memoryKiB, uint32_t parallelism,
               uint8_t* out, size_t outLen, bool argon2id) {
    return argon2KdfEx(password, passwordLen, salt, saltLen, nullptr, 0, nullptr, 0,
                       timeCost, memoryKiB, parallelism, out, outLen, argon2id);
}

} // namespace crypto
} // namespace byteback
