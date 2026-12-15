#include "agent/tls_channel.h"
#include "agent/remote_protocol.h"

#include "mbedtls/ssl.h"
#include "mbedtls/entropy.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/error.h"
#include "mbedtls/net_sockets.h"

#include <cstring>
#include <mutex>

namespace byteback {
namespace remote {

namespace {

struct MbedTlsGlobal {
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context ctr_drbg;
    bool ready = false;

    MbedTlsGlobal() {
        mbedtls_entropy_init(&entropy);
        mbedtls_ctr_drbg_init(&ctr_drbg);
        const char* pers = "byteback-remote";
        ready = mbedtls_ctr_drbg_seed(&ctr_drbg, mbedtls_entropy_func, &entropy,
                                      reinterpret_cast<const unsigned char*>(pers),
                                      std::strlen(pers)) == 0;
    }
    ~MbedTlsGlobal() {
        mbedtls_ctr_drbg_free(&ctr_drbg);
        mbedtls_entropy_free(&entropy);
    }
};

// mbedTLS keeps one DRBG per process here; concurrent agent sessions and
// clients draw randomness from multiple threads, so guard it.
std::mutex g_mbedMutex;
MbedTlsGlobal& global() {
    static MbedTlsGlobal g;
    return g;
}

// ctr_drbg is process-global state; every draw is serialized, but callers
// never hold the lock across network IO — a same-process peer (tests) must
// be able to draw randomness while the other side blocks in a handshake.
int lockedDrbgRandom(void* ctx, unsigned char* out, size_t len) {
    std::lock_guard<std::mutex> lock(g_mbedMutex);
    return mbedtls_ctr_drbg_random(ctx, out, len);
}

int bioSend(void* ctx, const unsigned char* buf, size_t len) {
    const SockHandle s = static_cast<SockHandle>(reinterpret_cast<intptr_t>(ctx));
    const int rc = sockSend(s, buf, len);
    if (rc < 0) return MBEDTLS_ERR_NET_SEND_FAILED;
    return rc;
}

int bioRecv(void* ctx, unsigned char* buf, size_t len) {
    const SockHandle s = static_cast<SockHandle>(reinterpret_cast<intptr_t>(ctx));
    const int rc = sockRecv(s, buf, len);
    if (rc < 0) return MBEDTLS_ERR_NET_RECV_FAILED;
    if (rc == 0) return MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY;
    return rc;
}

} // namespace

struct TlsChannel::Impl {
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    SockHandle sock = kInvalidSock;

    Impl() {
        mbedtls_ssl_init(&ssl);
        mbedtls_ssl_config_init(&conf);
    }
    ~Impl() {
        mbedtls_ssl_free(&ssl);
        mbedtls_ssl_config_free(&conf);
    }
};

std::unique_ptr<TlsChannel> TlsChannel::handshakeImpl(SockHandle sock,
                                                        const std::vector<uint8_t>& psk,
                                                        bool server, std::string& err) {
    if (psk.size() < 16) {
        err = "TLS PSK too short (minimum 128 bits)";
        return nullptr;
    }
    if (!global().ready) {
        err = "TLS entropy init failed";
        return nullptr;
    }
    auto ch = std::unique_ptr<TlsChannel>(new TlsChannel());
    ch->impl_ = std::make_unique<Impl>();
    auto& impl = *ch->impl_;
    impl.sock = sock;

    const int endpoint = server ? MBEDTLS_SSL_IS_SERVER : MBEDTLS_SSL_IS_CLIENT;
    int rc = mbedtls_ssl_config_defaults(&impl.conf, endpoint, MBEDTLS_SSL_TRANSPORT_STREAM,
                                         MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc != 0) {
        err = "TLS config defaults failed";
        return nullptr;
    }
    mbedtls_ssl_conf_min_tls_version(&impl.conf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_max_tls_version(&impl.conf, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_authmode(&impl.conf, MBEDTLS_SSL_VERIFY_NONE);
#if defined(MBEDTLS_SSL_SESSION_TICKETS)
    // PSK-only protocol: resumption tickets are useless, and a NewSessionTicket
    // interrupting ssl_read would look like a transport failure to the RPC
    // layer. Keep the wire strictly request/response.
    mbedtls_ssl_conf_session_tickets(&impl.conf, MBEDTLS_SSL_SESSION_TICKETS_DISABLED);
#endif
    mbedtls_ssl_conf_rng(&impl.conf, lockedDrbgRandom, &global().ctr_drbg);
    rc = mbedtls_ssl_conf_psk(&impl.conf, psk.data(), psk.size(),
                              reinterpret_cast<const unsigned char*>(kPskIdentity),
                              std::strlen(kPskIdentity));
    if (rc != 0) {
        err = "TLS PSK config failed";
        return nullptr;
    }
    rc = mbedtls_ssl_setup(&impl.ssl, &impl.conf);
    if (rc != 0) {
        err = "TLS setup failed";
        return nullptr;
    }
    mbedtls_ssl_set_bio(&impl.ssl, reinterpret_cast<void*>(static_cast<intptr_t>(sock)), bioSend,
                        bioRecv, nullptr);
    while ((rc = mbedtls_ssl_handshake(&impl.ssl)) != 0) {
        if (rc != MBEDTLS_ERR_SSL_WANT_READ && rc != MBEDTLS_ERR_SSL_WANT_WRITE) {
            char buf[128] = {};
            mbedtls_strerror(rc, buf, sizeof(buf));
            err = std::string("TLS handshake failed: ") + buf;
            return nullptr;
        }
    }
    return ch;
}

std::unique_ptr<TlsChannel> TlsChannel::serverHandshake(SockHandle sock,
                                                        const std::vector<uint8_t>& psk,
                                                        std::string& err) {
    return handshakeImpl(sock, psk, true, err);
}

std::unique_ptr<TlsChannel> TlsChannel::clientHandshake(SockHandle sock,
                                                        const std::vector<uint8_t>& psk,
                                                        std::string& err) {
    return handshakeImpl(sock, psk, false, err);
}

TlsChannel::~TlsChannel() = default;

bool TlsChannel::readExact(uint8_t* buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        const int rc = mbedtls_ssl_read(&impl_->ssl, buf + got, len - got);
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
        if (rc == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) continue;
        if (rc <= 0) return false;
        got += static_cast<size_t>(rc);
    }
    return true;
}

bool TlsChannel::writeExact(const uint8_t* buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        const int rc = mbedtls_ssl_write(&impl_->ssl, buf + sent, len - sent);
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
        if (rc <= 0) return false;
        sent += static_cast<size_t>(rc);
    }
    return true;
}

bool TlsChannel::readMessage(uint8_t& opcode, std::vector<uint8_t>& payload) {
    uint8_t hdr[4]{};
    if (!readExact(hdr, sizeof(hdr))) return false;
    const uint32_t len = (static_cast<uint32_t>(hdr[0]) << 24) |
                         (static_cast<uint32_t>(hdr[1]) << 16) |
                         (static_cast<uint32_t>(hdr[2]) << 8) | hdr[3];
    if (len == 0 || len > kMaxMessageBytes) return false;
    std::vector<uint8_t> body(len);
    if (!readExact(body.data(), len)) return false;
    opcode = body[0];
    payload.assign(body.begin() + 1, body.end());
    return true;
}

bool TlsChannel::writeMessage(uint8_t opcode, const std::vector<uint8_t>& payload) {
    if (payload.size() > static_cast<size_t>(kMaxMessageBytes) - 1u) return false;
    std::vector<uint8_t> framed;
    encodeMessage(framed, opcode, payload);
    return writeExact(framed.data(), framed.size());
}

void TlsChannel::shutdown() {
    mbedtls_ssl_close_notify(&impl_->ssl);
}

bool decodePairingToken(const std::string& text, std::vector<uint8_t>& pskOut) {
    std::string hex;
    for (char c : text) {
        if (c == ' ' || c == '-' || c == '\t' || c == '\r' || c == '\n') continue;
        hex.push_back(c);
    }
    // Enforce at least 128-bit (16 bytes / 32 hex chars) PSK strength.
    if (hex.size() < 32 || (hex.size() % 2) != 0) return false;
    std::vector<uint8_t> out;
    for (size_t i = 0; i < hex.size(); i += 2) {
        auto nib = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        const int hi = nib(hex[i]);
        const int lo = nib(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    pskOut = std::move(out);
    return true;
}

bool generatePairingToken(std::vector<uint8_t>& pskOut, std::string& textOut) {
    if (!global().ready) return false;
    pskOut.resize(32);
    std::lock_guard<std::mutex> lock(g_mbedMutex);
    if (mbedtls_ctr_drbg_random(&global().ctr_drbg, pskOut.data(), pskOut.size()) != 0) {
        return false;
    }
    static const char* digits = "0123456789abcdef";
    textOut.clear();
    for (size_t i = 0; i < pskOut.size(); ++i) {
        textOut.push_back(digits[pskOut[i] >> 4]);
        textOut.push_back(digits[pskOut[i] & 15]);
        if ((i % 4) == 3 && i + 1 < pskOut.size()) textOut.push_back('-');
    }
    return true;
}

} // namespace remote
} // namespace byteback
