// byteback-agent — read-only remote recovery agent.
//
// Serves physical disk block reads, the drive list and SMART health over
// TLS 1.3 PSK to a byteback shell on the LAN. The wire protocol has NO write
// opcodes; the agent opens every disk read-only at the OS level on top.
//
// Usage: byteback-agent [--bind <addr>] [--port <port>]
// Prints the pairing token to stdout once — the user reads it to the operator
// of the connecting shell. The token is the TLS-PSK secret, so stdout is the
// trust boundary: anyone who reads it can read the disks while the agent runs.

#include "agent/agent_server.h"
#include "agent/tls_channel.h"
#include "byteback_io.h"
#include "byteback_smart.h"

#include <atomic>
#include <charconv>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#ifdef _WIN32
#include <io.h>
#include <windows.h>
#define isatty _isatty
#define fileno _fileno
#else
#include <unistd.h>
#endif

namespace {

using namespace byteback;

// Physical drive backend: enumerates with DiskReader, keeps a bounded LRU of
// open DiskReader handles, and sector-aligns reads underneath the byte-granular
// protocol.
class PhysicalBackend final : public remote::AgentBackend {
public:
    static constexpr size_t kMaxCachedReaders = 8;

    ~PhysicalBackend() override {
        closeAll();
    }

    void closeAll() {
        std::lock_guard<std::mutex> lock(mutex_);
        for (auto& kv : readers_) {
            if (kv.second.reader) kv.second.reader->closeDrive();
        }
        readers_.clear();
        lru_.clear();
    }

    std::vector<remote::DriveEntry> listDrives() override {
        std::lock_guard<std::mutex> lock(mutex_);
        DiskReader probe;
        std::vector<remote::DriveEntry> out;
        for (const auto& d : probe.enumerateDrives()) {
            remote::DriveEntry e;
            e.index = static_cast<uint32_t>(d.index);
            e.sizeBytes = d.sizeBytes;
            e.model = d.model;
            e.serial = d.serial;
            e.ssd = (d.type == "SSD");
            e.removable = (d.type == "USB");
            out.push_back(std::move(e));
        }
        return out;
    }

    bool openReadOnly(uint32_t index, uint64_t& sizeOut, std::string& err) override {
        std::lock_guard<std::mutex> lock(mutex_);
        DiskReader* r = readerFor(index, err);
        if (!r) return false;
        sizeOut = r->getDiskSize();
        return true;
    }

    bool readBlock(uint32_t index, uint64_t offset, uint32_t len, std::vector<uint8_t>& out,
                   std::string& err) override {
        std::lock_guard<std::mutex> lock(mutex_);
        DiskReader* r = readerFor(index, err);
        if (!r) return false;
        const uint64_t size = r->getDiskSize();
        if (offset > size || len > size - offset) {
            err = "read out of range";
            return false;
        }
        const uint32_t ss = r->getSectorSize() ? r->getSectorSize() : 512;
        const uint64_t alignedStart = (offset / ss) * ss;
        const uint32_t skip = static_cast<uint32_t>(offset - alignedStart);
        const uint64_t alignedLen64 = ((static_cast<uint64_t>(skip) + len + ss - 1) / ss) * ss;
        if (alignedLen64 > UINT32_MAX) {
            err = "read too large";
            return false;
        }
        std::vector<uint8_t> scratch(static_cast<size_t>(alignedLen64));
        ReadResult res = r->readSectors(alignedStart, static_cast<uint32_t>(alignedLen64),
                                        scratch.data());
        if (!res.success || res.bytesRead < static_cast<uint64_t>(skip) + len) {
            err = res.error.empty() ? "disk read failed" : res.error;
            return false;
        }
        out.assign(scratch.begin() + static_cast<ptrdiff_t>(skip),
                   scratch.begin() + static_cast<ptrdiff_t>(skip + len));
        return true;
    }

    bool getSmart(uint32_t index, std::vector<uint8_t>& out, std::string& err) override {
        std::lock_guard<std::mutex> lock(mutex_);
        SmartMonitor mon;
        const SmartStatus st = mon.getSmartStatus(static_cast<int>(index));
        if (!st.isValid) {
            err = "SMART not available";
            return false;
        }
        // Opaque compact blob: model\0health\0 — the shell formats it.
        out.assign(st.driveModel.begin(), st.driveModel.end());
        out.push_back(0);
        out.insert(out.end(), st.healthScore.begin(), st.healthScore.end());
        out.push_back(0);
        return true;
    }

private:
    struct ReaderEntry {
        std::unique_ptr<DiskReader> reader;
        std::list<uint32_t>::iterator lruIt;
    };

    // Caller must hold mutex_.
    DiskReader* readerFor(uint32_t index, std::string& err) {
        auto it = readers_.find(index);
        if (it != readers_.end()) {
            lru_.splice(lru_.begin(), lru_, it->second.lruIt);
            return it->second.reader.get();
        }
        auto r = std::make_unique<DiskReader>();
        if (!r->openDrive(static_cast<int>(index))) {
            err = "cannot open disk " + std::to_string(index) +
                  " read-only (agent needs admin/root for raw disks)";
            return nullptr;
        }
        while (readers_.size() >= kMaxCachedReaders && !lru_.empty()) {
            const uint32_t victim = lru_.back();
            lru_.pop_back();
            auto vit = readers_.find(victim);
            if (vit != readers_.end()) {
                if (vit->second.reader) vit->second.reader->closeDrive();
                readers_.erase(vit);
            }
        }
        lru_.push_front(index);
        DiskReader* raw = r.get();
        readers_.emplace(index, ReaderEntry{std::move(r), lru_.begin()});
        return raw;
    }

    std::mutex mutex_;
    std::list<uint32_t> lru_;
    std::unordered_map<uint32_t, ReaderEntry> readers_;
};

} // namespace

int main(int argc, char** argv) {
    std::string bindAddr = "127.0.0.1";
    uint16_t port = 0; // ephemeral by default: one less thing to collide
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--bind") == 0) {
            if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                std::fprintf(stderr, "--bind requires an address argument\n");
                return 2;
            }
            bindAddr = argv[++i];
        } else if (std::strcmp(argv[i], "--port") == 0) {
            if (i + 1 >= argc) {
                std::fprintf(stderr, "--port requires a port number (1-65535)\n");
                return 2;
            }
            const char* arg = argv[++i];
            const char* end = arg + std::strlen(arg);
            unsigned int parsed = 0;
            const auto res = std::from_chars(arg, end, parsed);
            if (res.ec != std::errc{} || res.ptr != end || parsed < 1u || parsed > 65535u) {
                std::fprintf(stderr, "invalid --port value (expected 1..65535): %s\n", arg);
                return 2;
            }
            port = static_cast<uint16_t>(parsed);
        } else if (std::strcmp(argv[i], "--help") == 0) {
            std::printf("byteback-agent [--bind <addr>] [--port <port>]\n"
                        "Serves local disks READ-ONLY over TLS 1.3 PSK.\n"
                        "Defaults to --bind 127.0.0.1 (pass a LAN IP or 0.0.0.0 for LAN access).\n");
            return 0;
        } else {
            std::fprintf(stderr, "unknown argument: %s\n", argv[i]);
            return 2;
        }
    }

    std::vector<uint8_t> psk;
    std::string token;
    if (!byteback::remote::generatePairingToken(psk, token)) {
        std::fprintf(stderr, "cannot generate pairing token\n");
        return 1;
    }

    PhysicalBackend backend;
    byteback::remote::AgentServer server(backend, psk);
    std::string err;
    if (!server.start(bindAddr, port, err)) {
        std::fprintf(stderr, "agent cannot listen: %s\n", err.c_str());
        return 1;
    }

    std::printf("byteback-agent ready\n");
    std::printf("  listen: %s:%u\n", bindAddr.c_str(), static_cast<unsigned>(port));
    std::printf("  pairing token: %s\n", token.c_str());
    std::printf("The token is the encryption key — read it aloud or type it,\n"
                "never send it over the network. Ctrl+C to stop.\n");
    std::fflush(stdout);

    // Run until Ctrl+C / terminate. No write opcodes exist to guard against;
    // the loop just keeps the process alive.
    while (server.running()) {
#ifdef _WIN32
        Sleep(1000);
#else
        sleep(1);
#endif
    }
    server.stop();
    backend.closeAll();
    return 0;
}
