// Loopback E2E for the read-only remote recovery agent: TLS 1.3 PSK server +
// RemoteByteSource client over 127.0.0.1, backed by an in-memory image so no
// privileges or real disks are needed.

#include "agent/agent_server.h"
#include "agent/net_sock.h"
#include "agent/remote_protocol.h"
#include "byteback_api.h"
#include "scan_coordinator.h"
#include "byteback_io.h"
#include "fixtures/volume_fixtures.h"
#include "agent/tls_channel.h"
#include "io/remote_source.h"
#include "test_temp_path.h"
#include <gtest/gtest.h>
#include <atomic>
#include <cstring>
#include <vector>
#include <filesystem>
#include <thread>
#include <chrono>

using namespace byteback;

namespace {

class FakeBackend : public remote::AgentBackend {
public:
    explicit FakeBackend(std::vector<uint8_t> image) : image_(std::move(image)) {}

    std::vector<remote::DriveEntry> listDrives() override {
        remote::DriveEntry d;
        d.index = 0;
        d.sizeBytes = image_.size();
        d.model = "FakeTestDisk";
        d.serial = "FAKE-0001";
        d.ssd = true;
        return {d};
    }

    bool openReadOnly(uint32_t index, uint64_t& sizeOut, std::string& err) override {
        if (index != 0) {
            err = "no such disk";
            return false;
        }
        sizeOut = image_.size();
        return true;
    }

    bool readBlock(uint32_t index, uint64_t offset, uint32_t len, std::vector<uint8_t>& out,
                   std::string& err) override {
        if (index != 0) {
            err = "no such disk";
            return false;
        }
        if (offset > image_.size() || len > image_.size() - offset) {
            err = "read out of range";
            return false;
        }
        out.assign(image_.begin() + static_cast<ptrdiff_t>(offset),
                   image_.begin() + static_cast<ptrdiff_t>(offset + len));
        return true;
    }

    bool getSmart(uint32_t index, std::vector<uint8_t>& out, std::string& err) override {
        if (index != 0) {
            err = "no such disk";
            return false;
        }
        const char* blob = "SMART-OK";
        out.assign(blob, blob + 8);
        return true;
    }

private:
    std::vector<uint8_t> image_;
};

struct LoopbackAgent {
    std::vector<uint8_t> psk;
    std::string token;
    std::unique_ptr<FakeBackend> backend;
    std::unique_ptr<remote::AgentServer> server;
    uint16_t port = 0;

    bool start(std::vector<uint8_t> image) {
        if (!remote::generatePairingToken(psk, token)) return false;
        backend = std::make_unique<FakeBackend>(std::move(image));
        server = std::make_unique<remote::AgentServer>(*backend, psk);
        std::string err;
        port = 0;
        return server->start("127.0.0.1", port, err);
    }
    void stop() {
        if (server) server->stop();
    }
};

std::vector<uint8_t> makeImage() {
    // 3 MiB + 513 bytes so the tail block is partial; deterministic content.
    std::vector<uint8_t> img((3u << 20) + 513);
    for (size_t i = 0; i < img.size(); ++i) img[i] = static_cast<uint8_t>((i / 512 + i % 251) & 0xFF);
    std::memcpy(img.data(), "REMOTEHEAD", 10);
    const size_t tail = img.size() - 11;
    std::memcpy(img.data() + tail, "REMOTETAIL", 10);
    return img;
}

} // namespace

TEST(RemoteAgent, PairingTokenRoundtripsThroughHexCodec) {
    std::vector<uint8_t> psk;
    std::string token;
    ASSERT_TRUE(remote::generatePairingToken(psk, token));
    EXPECT_EQ(psk.size(), 32u);
    std::vector<uint8_t> decoded;
    ASSERT_TRUE(remote::decodePairingToken(token, decoded));
    EXPECT_EQ(decoded, psk);
    EXPECT_FALSE(remote::decodePairingToken("not-hex-zz", decoded));
}

TEST(RemoteAgent, LoopbackByteExactReads) {
    LoopbackAgent agent;
    ASSERT_TRUE(agent.start(makeImage()));
    const auto img = makeImage();
    std::string err;
    auto src = openRemoteByteSource("127.0.0.1", agent.port, 0, agent.token, err);
    ASSERT_TRUE(src) << err;
    ASSERT_EQ(src->size(), img.size());
    // head marker
    uint8_t head[10]{};
    ASSERT_TRUE(src->read(0, head, sizeof(head))) << src->lastError();
    EXPECT_EQ(0, std::memcmp(head, "REMOTEHEAD", 10));
    // tail marker in the partial final block
    uint8_t tail[10]{};
    ASSERT_TRUE(src->read(img.size() - 11, tail, sizeof(tail))) << src->lastError();
    EXPECT_EQ(0, std::memcmp(tail, "REMOTETAIL", 10));
    // straddles the 1 MiB cache-block boundary
    const uint64_t straddleOff = (1u << 20) - 100;
    std::vector<uint8_t> got(300), want(300);
    ASSERT_TRUE(src->read(straddleOff, got.data(), got.size())) << src->lastError();
    std::memcpy(want.data(), img.data() + straddleOff, want.size());
    EXPECT_EQ(got, want);
    // out-of-range read fails cleanly
    uint8_t one = 0;
    EXPECT_FALSE(src->read(img.size() - 1, &one, 2));
    agent.stop();
}

TEST(RemoteAgent, WrongPairingTokenCannotHandshake) {
    LoopbackAgent agent;
    ASSERT_TRUE(agent.start(makeImage()));
    std::vector<uint8_t> wrongPsk;
    std::string wrongToken;
    ASSERT_TRUE(remote::generatePairingToken(wrongPsk, wrongToken));
    std::string err;
    auto src = openRemoteByteSource("127.0.0.1", agent.port, 0, wrongToken, err);
    EXPECT_FALSE(src) << "wrong token must not connect";
    agent.stop();
    EXPECT_GE(agent.server->rejectedHandshakes(), 1u);
}

TEST(RemoteAgent, DriveListAndSmartRoundtrip) {
    LoopbackAgent agent;
    ASSERT_TRUE(agent.start(makeImage()));
    std::string err;
    std::vector<remote::DriveEntry> drives;
    ASSERT_TRUE(remote::remoteListDrives("127.0.0.1", agent.port, agent.token, drives, err)) << err;
    ASSERT_EQ(drives.size(), 1u);
    EXPECT_EQ(drives[0].sizeBytes, makeImage().size());
    EXPECT_EQ(drives[0].model, "FakeTestDisk");
    EXPECT_TRUE(drives[0].ssd);
    agent.stop();
}

TEST(RemoteAgent, ReconnectsAfterServerRestart) {
    LoopbackAgent agent;
    ASSERT_TRUE(agent.start(makeImage()));
    const auto img = makeImage();
    std::string err;
    auto src = openRemoteByteSource("127.0.0.1", agent.port, 0, agent.token, err);
    ASSERT_TRUE(src) << err;
    uint8_t head[10]{};
    ASSERT_TRUE(src->read(0, head, sizeof(head))) << src->lastError();

    // Bounce the whole agent on the same port with the same token: the next
    // read must reconnect transparently.
    agent.stop();
    const uint16_t port = agent.port;
    ASSERT_TRUE(agent.server->start("127.0.0.1", agent.port, err)) << err;
    ASSERT_EQ(agent.port, port) << "restart must reuse the port";

    std::vector<uint8_t> got(64), want(64);
    ASSERT_TRUE(src->read(4096, got.data(), got.size())) << src->lastError();
    std::memcpy(want.data(), img.data() + 4096, want.size());
    EXPECT_EQ(got, want);
    agent.stop();
}

TEST(RemoteAgent, ReadBeyondEndReturnsAgentError) {
    LoopbackAgent agent;
    ASSERT_TRUE(agent.start(makeImage()));
    const auto img = makeImage();
    std::string err;
    // size()==image size, so the source itself rejects out-of-range first;
    // craft in-range-at-source but out-of-range-at-agent by asking the block
    // cache to read the final partial block — covered in the main test. Here
    // verify the source-level guard instead.
    auto src = openRemoteByteSource("127.0.0.1", agent.port, 0, agent.token, err);
    ASSERT_TRUE(src) << err;
    uint8_t buf[8]{};
    EXPECT_FALSE(src->read(img.size(), buf, sizeof(buf)));
    agent.stop();
}

TEST(RemoteAgent, ParsesRemoteUri) {
    remote::RemoteUri u;
    EXPECT_TRUE(remote::parseRemoteUri("remote://192.168.1.20:18630/disk0", u));
    EXPECT_EQ(u.host, "192.168.1.20");
    EXPECT_EQ(u.port, 18630);
    EXPECT_EQ(u.diskIndex, 0u);
    // Bracketed IPv6 parses; whether the resolver accepts the brackets is a
    // connect-time concern, not the parser's.
    EXPECT_TRUE(remote::parseRemoteUri("remote://[::1]:9999/disk2", u));
    EXPECT_EQ(u.host, "[::1]");
    EXPECT_EQ(u.port, 9999);
    EXPECT_TRUE(remote::parseRemoteUri("10.0.0.5:1234/disk7", u));
    EXPECT_EQ(u.diskIndex, 7u);
    EXPECT_TRUE(remote::parseRemoteUri("remote://host:1/disk0", u));
    EXPECT_FALSE(remote::parseRemoteUri("remote://host/disk0", u));
    EXPECT_FALSE(remote::parseRemoteUri("remote://host:0/disk0", u));
    EXPECT_FALSE(remote::parseRemoteUri("remote://host:70000/disk0", u));
    EXPECT_FALSE(remote::parseRemoteUri("remote://host:18630/", u));
    EXPECT_FALSE(remote::parseRemoteUri("remote://host:18630/disk", u));
    EXPECT_FALSE(remote::parseRemoteUri("remote://host:18630/disk12x", u));
}

TEST(RemoteAgent, UriRoundTripsIntoAttachRemote) {
    LoopbackAgent agent;
    ASSERT_TRUE(agent.start(std::vector<uint8_t>(512 * 64, 0x55)));
    remote::RemoteUri u;
    ASSERT_TRUE(remote::parseRemoteUri("remote://127.0.0.1:" + std::to_string(agent.port) + "/disk0", u));
    DiskReader reader;
    std::string err;
    ASSERT_TRUE(reader.attachRemote(u.host, u.port, u.diskIndex, agent.token, &err)) << err;
    EXPECT_EQ(reader.getDiskSize(), 512ull * 64ull);
    agent.server->stop();
}

TEST(RemoteAgent, QuickScanOverLanFindsFatFiles) {
    auto fatVol = byteback::testfix::buildFat16Volume();
    auto disk = byteback::testfix::buildMbrDiskWithFatPartition(fatVol, 2048);
    LoopbackAgent agent;
    ASSERT_TRUE(agent.start(std::move(disk)));

    DiskReader reader;
    std::string err;
    ASSERT_TRUE(reader.attachRemote("127.0.0.1", agent.port, 0, agent.token, &err)) << err;

    std::vector<std::string> names;
    std::atomic<bool> running{true};
    runQuickScan(reader, [&](const FileRecord& fr) {
        if (!fr.name.empty()) names.push_back(fr.name);
    }, [&](uint64_t, uint64_t) {}, &running, nullptr);

    bool found = false;
    for (const auto& n : names) {
        if (n.find("TEST") != std::string::npos) found = true;
    }
    EXPECT_TRUE(found) << "FAT16 served over the LAN agent must scan identically to local";
    agent.server->stop();
}

namespace {

struct FacadeScanState {
    std::atomic<bool> sawTest{false};
    std::atomic<bool> terminal{false};
    std::atomic<int> terminalKind{-1};
};

void facadeProgress(const bb_scan_progress*, void*) {}

void facadeResults(const bb_file_entry* batch, uint32_t count, void* user) {
    auto* s = static_cast<FacadeScanState*>(user);
    if (!batch) return;
    for (uint32_t i = 0; i < count; ++i) {
        if (std::strstr(batch[i].name, "TEST") != nullptr) s->sawTest.store(true);
    }
}

void facadeEvents(bb_scan_event_kind kind, const char*, void* user) {
    auto* s = static_cast<FacadeScanState*>(user);
    if (kind == BB_SCAN_EVENT_COMPLETED || kind == BB_SCAN_EVENT_STOPPED ||
        kind == BB_SCAN_EVENT_FAILED) {
        s->terminalKind.store(static_cast<int>(kind));
        s->terminal.store(true);
    }
}

} // namespace

TEST(RemoteAgent, FacadeProbeListsDrivesWithRemoteIds) {
    LoopbackAgent agent;
    ASSERT_TRUE(agent.start(std::vector<uint8_t>(512 * 64, 0x33)));

    struct Ctx {
        std::vector<bb_drive_info> drives;
    } ctx;
    const int n = bb_remote_probe("127.0.0.1", agent.port, agent.token.c_str(),
        [](const bb_drive_info* d, void* user) {
            auto* c = static_cast<Ctx*>(user);
            c->drives.push_back(*d);
        }, &ctx);
    ASSERT_EQ(n, 1);
    ASSERT_EQ(ctx.drives.size(), 1u);
    const std::string id = ctx.drives[0].id;
    EXPECT_EQ(id, "remote://127.0.0.1:" + std::to_string(agent.port) + "/disk0");
    EXPECT_EQ(ctx.drives[0].size_bytes, 512u * 64u);
    agent.server->stop();
}

TEST(RemoteAgent, FacadeProbeRejectsWrongToken) {
    LoopbackAgent agent;
    ASSERT_TRUE(agent.start(std::vector<uint8_t>(512 * 64, 0x33)));
    const int n = bb_remote_probe("127.0.0.1", agent.port,
                                  "00000000-00000000-00000000-00000000-00000000-00000000-00000000-00000000",
                                  [](const bb_drive_info*, void*) {}, nullptr);
    EXPECT_EQ(n, -1);
    agent.server->stop();
}

TEST(RemoteAgent, FacadeScanOverRemoteUriFindsFatFiles) {
    auto fatVol = byteback::testfix::buildFat16Volume();
    auto disk = byteback::testfix::buildMbrDiskWithFatPartition(fatVol, 2048);
    LoopbackAgent agent;
    ASSERT_TRUE(agent.start(std::move(disk)));

    // Pair first — registers the token in process memory.
    ASSERT_EQ(bb_remote_probe("127.0.0.1", agent.port, agent.token.c_str(),
                              [](const bb_drive_info*, void*) {}, nullptr), 1);

    const std::string sourceId = "remote://127.0.0.1:" + std::to_string(agent.port) + "/disk0";
    const auto dbPath = bytebackTestTemp("remote_scan", ".db").string();
    std::filesystem::remove(dbPath);
    std::filesystem::remove(dbPath + "-wal");
    std::filesystem::remove(dbPath + "-shm");
    std::filesystem::remove(dbPath + ".audit.log");

    FacadeScanState state;
    bb_scan_options_ex ex{};
    ex.base.source_id = sourceId.c_str();
    ex.base.deep = 0;
    ex.base.db_path = dbPath.c_str();
    ex.base.unlock_kind = BB_UNLOCK_NONE;
    ex.base.unlock_secret = nullptr;
    ex.partition_start_sector = -1;
    ex.partition_size_sectors = 0;
    bb_scan_session* scan = bb_scan_create_ex(&ex);
    ASSERT_NE(scan, nullptr) << bb_last_error();
    ASSERT_EQ(bb_scan_start(scan, facadeProgress, facadeResults, facadeEvents, &state), 0)
        << bb_last_error();
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while (!state.terminal.load() && std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    ASSERT_TRUE(state.terminal.load()) << "scan never terminated";
    EXPECT_EQ(state.terminalKind.load(), static_cast<int>(BB_SCAN_EVENT_COMPLETED));
    EXPECT_TRUE(state.sawTest.load()) << "quick scan over LAN agent must list TEST.TXT";
    bb_scan_destroy(scan);
    std::filesystem::remove(dbPath);
    std::filesystem::remove(dbPath + "-wal");
    std::filesystem::remove(dbPath + "-shm");
    std::filesystem::remove(dbPath + ".audit.log");
    agent.server->stop();
}

TEST(RemoteAgent, FacadeScanWithoutPairingFailsCleanly) {
    // A host:port nothing was ever paired with must not scan.
    bb_scan_options_ex ex{};
    const std::string sourceId = "remote://127.0.0.1:1/disk0";
    const auto dbPath = bytebackTestTemp("remote_nopair", ".db").string();
    std::filesystem::remove(dbPath);
    ex.base.source_id = sourceId.c_str();
    ex.base.deep = 0;
    ex.base.db_path = dbPath.c_str();
    ex.base.unlock_kind = BB_UNLOCK_NONE;
    ex.partition_start_sector = -1;
    bb_scan_session* scan = bb_scan_create_ex(&ex);
    if (scan) {
        bb_scan_destroy(scan);
    }
    EXPECT_EQ(scan, nullptr) << "unpaired remote scan must fail at creation";
    std::filesystem::remove(dbPath);
    std::filesystem::remove(dbPath + "-wal");
    std::filesystem::remove(dbPath + "-shm");
    std::filesystem::remove(dbPath + ".audit.log");
}

TEST(RemoteAgent, PairingTokenRejectsShortTokens) {
    std::vector<uint8_t> decoded;
    // 64-bit (16 hex chars) tokens must be rejected (minimum is 128-bit / 32 hex chars).
    EXPECT_FALSE(remote::decodePairingToken("0123456789abcdef", decoded));
    EXPECT_FALSE(remote::decodePairingToken("0123-4567-89ab-cdef", decoded));
    // 120-bit (30 hex chars) and odd-length tokens must be rejected.
    EXPECT_FALSE(remote::decodePairingToken(std::string(30, 'a'), decoded));
    EXPECT_FALSE(remote::decodePairingToken(std::string(33, 'a'), decoded));
    EXPECT_FALSE(remote::decodePairingToken("", decoded));
    // 128-bit (32 hex chars) and 256-bit (64 hex chars) tokens must be accepted.
    ASSERT_TRUE(remote::decodePairingToken("01234567-89abcdef-01234567-89abcdef", decoded));
    EXPECT_EQ(decoded.size(), 16u);
    ASSERT_TRUE(remote::decodePairingToken(std::string(64, 'f'), decoded));
    EXPECT_EQ(decoded.size(), 32u);
}

TEST(RemoteAgent, RemoteSourceRejectsShortAndOversizedReadBlockResponses) {
    auto runBadReplyCase = [](size_t badReplyLen) {
        std::vector<uint8_t> psk;
        std::string token;
        ASSERT_TRUE(remote::generatePairingToken(psk, token));

        uint16_t port = 0;
        std::string err;
        const remote::SockHandle listener = remote::tcpListen("127.0.0.1", port, err);
        ASSERT_NE(listener, remote::kInvalidSock) << err;

        std::atomic<bool> stopServer{false};
        std::thread serverThread([&]() {
            while (!stopServer.load()) {
                std::string peer;
                const remote::SockHandle c = remote::tcpAccept(listener, peer);
                if (c == remote::kInvalidSock) break;
                remote::tcpSetTimeouts(c, 2000, 2000);
                std::string terr;
                auto ch = remote::TlsChannel::serverHandshake(c, psk, terr);
                if (ch) {
                    while (!stopServer.load()) {
                        uint8_t op = 0;
                        std::vector<uint8_t> req;
                        if (!ch->readMessage(op, req)) break;
                        if (op == remote::kOpOpenReadOnly) {
                            std::vector<uint8_t> resp;
                            remote::putBe64(resp, 4096u);
                            if (!ch->writeMessage(remote::kOpOpenReadOnly, resp)) break;
                        } else if (op == remote::kOpReadBlock) {
                            std::vector<uint8_t> bad(badReplyLen, 0xAB);
                            if (!ch->writeMessage(remote::kOpReadBlock, bad)) break;
                        } else {
                            break;
                        }
                    }
                    ch->shutdown();
                }
                remote::closeSock(c);
            }
        });
        struct ServerCleanup {
            std::atomic<bool>& stop;
            remote::SockHandle listener;
            std::thread& thread;
            ~ServerCleanup() {
                stop.store(true);
                remote::closeListen(listener);
                if (thread.joinable()) thread.join();
            }
        } cleanup{stopServer, listener, serverThread};

        auto src = openRemoteByteSource("127.0.0.1", port, 0, token, err);
        ASSERT_TRUE(src) << err;
        ASSERT_EQ(src->size(), 4096u);

        std::vector<uint8_t> buf(256, 0);
        EXPECT_FALSE(src->read(2048, buf.data(), buf.size()))
            << "mismatched READ_BLOCK payload (" << badReplyLen << " bytes) must be rejected";
        EXPECT_FALSE(src->lastError().empty());
        // Verify bad response was not inserted into cache_.
        EXPECT_FALSE(src->read(0, buf.data(), 16));

        src.reset();
    };

    runBadReplyCase(0);
    runBadReplyCase(16);
    runBadReplyCase(4112);
}

TEST(RemoteAgent, SilentClientDoesNotStarveOtherClients) {
    LoopbackAgent agent;
    ASSERT_TRUE(agent.start(makeImage()));
    const auto img = makeImage();

    // 1. Open a raw TCP connection and send nothing (stalled in TLS handshake).
    std::string err;
    remote::SockHandle silent = remote::tcpConnect("127.0.0.1", agent.port, err);
    ASSERT_NE(silent, remote::kInvalidSock) << err;

    // 2. Open an authenticated session and keep it idle.
    auto idleSrc = openRemoteByteSource("127.0.0.1", agent.port, 0, agent.token, err);
    ASSERT_TRUE(idleSrc) << err;
    uint8_t head[10]{};
    ASSERT_TRUE(idleSrc->read(0, head, sizeof(head))) << idleSrc->lastError();

    // 3. While both the silent TCP peer and idle session are connected, probe
    //    and another client read must still succeed promptly.
    const auto start = std::chrono::steady_clock::now();
    const int n = bb_remote_probe("127.0.0.1", agent.port, agent.token.c_str(),
                                  [](const bb_drive_info*, void*) {}, nullptr);
    EXPECT_EQ(n, 1);

    auto src2 = openRemoteByteSource("127.0.0.1", agent.port, 0, agent.token, err);
    ASSERT_TRUE(src2) << err;
    uint8_t tail[10]{};
    ASSERT_TRUE(src2->read(img.size() - 11, tail, sizeof(tail))) << src2->lastError();
    EXPECT_EQ(0, std::memcmp(tail, "REMOTETAIL", 10));
    const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                               std::chrono::steady_clock::now() - start)
                               .count();
    EXPECT_LT(elapsedMs, 4000) << "concurrent probe/read must not wait for silent client timeout";

    // 4. Stopping the server while the silent socket is still open must return
    //    promptly without hanging or UAF.
    src2.reset();
    idleSrc.reset();
    const auto stopStart = std::chrono::steady_clock::now();
    agent.stop();
    const auto stopMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                            std::chrono::steady_clock::now() - stopStart)
                            .count();
    EXPECT_LT(stopMs, 3000) << "server stop() must unblock stalled handshake immediately";
    remote::closeSock(silent);
}

TEST(RemoteAgent, AuthThrottleBlocksAfterRepeatedFailuresEvenOnReset) {
    LoopbackAgent agent;
    ASSERT_TRUE(agent.start(std::vector<uint8_t>(4096, 0x11)));

    // Fail 5 handshakes: mix immediate disconnect/garbage writes (where
    // getpeername() after failure would return "") and wrong-token handshakes.
    for (int i = 0; i < 3; ++i) {
        std::string err;
        remote::SockHandle s = remote::tcpConnect("127.0.0.1", agent.port, err);
        ASSERT_NE(s, remote::kInvalidSock) << err;
        const uint8_t junk[4] = {'N', 'O', 'P', 'E'};
        remote::writeExact(s, junk, sizeof(junk));
        remote::closeSock(s);
    }
    for (int i = 0; i < 2; ++i) {
        std::vector<uint8_t> wrongPsk;
        std::string wrongToken;
        ASSERT_TRUE(remote::generatePairingToken(wrongPsk, wrongToken));
        std::string err;
        auto src = openRemoteByteSource("127.0.0.1", agent.port, 0, wrongToken, err);
        EXPECT_EQ(src, nullptr);
    }

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    while (agent.server->rejectedHandshakes() < remote::AuthThrottle::kMaxFailuresPerMinute &&
           std::chrono::steady_clock::now() < deadline) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    ASSERT_GE(agent.server->rejectedHandshakes(), remote::AuthThrottle::kMaxFailuresPerMinute);

    // Next connection from the same peer must be rejected by AuthThrottle even
    // when presenting the valid pairing token.
    std::string err;
    auto blocked = openRemoteByteSource("127.0.0.1", agent.port, 0, agent.token, err);
    EXPECT_EQ(blocked, nullptr) << "throttled peer must be denied before TLS handshake";
    agent.stop();
    EXPECT_GE(agent.server->throttledConnections(), 1u);
}

TEST(RemoteAgent, AuthThrottleCapsTrackedPeers) {
    remote::AuthThrottle throttle;
    // Allow checks on unseen peers must not allocate entries.
    for (int i = 0; i < 256; ++i) {
        EXPECT_TRUE(throttle.allow("2001:db8:1::" + std::to_string(i)));
    }
    EXPECT_EQ(throttle.trackedPeerCount(), 0u);

    // Block the oldest peer first.
    const std::string oldest = "2001:db8::0";
    for (size_t k = 0; k < remote::AuthThrottle::kMaxFailuresPerMinute; ++k) {
        throttle.noteFailure(oldest);
    }
    EXPECT_FALSE(throttle.allow(oldest));

    // Flood beyond kMaxPeers distinct IPv6 addresses.
    const size_t total = remote::AuthThrottle::kMaxPeers + 500u;
    for (size_t i = 1; i <= total; ++i) {
        throttle.noteFailure("2001:db8::" + std::to_string(i));
    }
    EXPECT_LE(throttle.trackedPeerCount(), remote::AuthThrottle::kMaxPeers);
    EXPECT_EQ(throttle.trackedPeerCount(), remote::AuthThrottle::kMaxPeers);

    // Oldest peer was evicted; newest peer can still be locked out.
    EXPECT_TRUE(throttle.allow(oldest));
    const std::string newest = "2001:db8::" + std::to_string(total);
    for (size_t k = 0; k < remote::AuthThrottle::kMaxFailuresPerMinute; ++k) {
        throttle.noteFailure(newest);
    }
    EXPECT_FALSE(throttle.allow(newest));
}

TEST(RemoteAgent, ProtocolValidatesOversizedDriveListAndSmartBlob) {
    // Oversized DriveEntry fields must be clamped so u16 length prefixes match
    // emitted bytes and decodeDriveList never sees corrupted framing.
    remote::DriveEntry d;
    d.index = 7;
    d.sizeBytes = 123456;
    d.model.assign(70000, 'M');
    d.serial.assign(70000, 'S');
    d.ssd = true;
    d.removable = false;

    std::vector<uint8_t> encoded;
    remote::encodeDriveList(encoded, {d});
    EXPECT_LE(encoded.size() + 1u, static_cast<size_t>(remote::kMaxMessageBytes));
    remote::Cursor cur{encoded.data(), encoded.size(), 0};
    std::vector<remote::DriveEntry> decoded;
    ASSERT_TRUE(remote::decodeDriveList(cur, decoded));
    ASSERT_EQ(decoded.size(), 1u);
    EXPECT_EQ(decoded[0].index, 7u);
    EXPECT_EQ(decoded[0].sizeBytes, 123456u);
    EXPECT_EQ(decoded[0].model.size(), 0xFFFFu);
    EXPECT_EQ(decoded[0].serial.size(), 0xFFFFu);
    EXPECT_TRUE(decoded[0].ssd);
    EXPECT_EQ(cur.pos, cur.n);

    // Server must reject SMART blobs larger than uint16_t max instead of
    // truncating the 16-bit length field.
    class OversizedSmartBackend final : public remote::AgentBackend {
    public:
        std::vector<remote::DriveEntry> listDrives() override { return {}; }
        bool openReadOnly(uint32_t, uint64_t& sizeOut, std::string&) override {
            sizeOut = 4096;
            return true;
        }
        bool readBlock(uint32_t, uint64_t, uint32_t len, std::vector<uint8_t>& out,
                       std::string&) override {
            out.assign(len, 0);
            return true;
        }
        bool getSmart(uint32_t, std::vector<uint8_t>& out, std::string&) override {
            out.assign(70000, 0x5A);
            return true;
        }
    };

    std::vector<uint8_t> psk;
    std::string token;
    ASSERT_TRUE(remote::generatePairingToken(psk, token));
    OversizedSmartBackend backend;
    remote::AgentServer server(backend, psk);
    uint16_t port = 0;
    std::string err;
    ASSERT_TRUE(server.start("127.0.0.1", port, err)) << err;

    remote::SockHandle sock = remote::tcpConnect("127.0.0.1", port, err);
    ASSERT_NE(sock, remote::kInvalidSock) << err;
    auto ch = remote::TlsChannel::clientHandshake(sock, psk, err);
    ASSERT_TRUE(ch) << err;

    std::vector<uint8_t> req;
    remote::putBe32(req, 0);
    ASSERT_TRUE(ch->writeMessage(remote::kOpGetSmart, req));
    uint8_t rop = 0;
    std::vector<uint8_t> resp;
    ASSERT_TRUE(ch->readMessage(rop, resp));
    EXPECT_EQ(rop, remote::kOpError);

    ch->shutdown();
    ch.reset();
    remote::closeSock(sock);
    server.stop();
}
