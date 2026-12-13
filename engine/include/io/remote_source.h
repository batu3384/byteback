#pragma once

// Remote recovery client: read-only ByteSource over a TLS 1.3 PSK connection
// to a byteback-agent on the LAN. Wire format in agent/remote_protocol.h.

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "agent/remote_protocol.h"
#include "io/byte_source.h"
#include "byteback_io.h"

namespace byteback {
namespace remote {

// List drives on a remote agent. Used by the connect dialog before picking a
// disk. The token is the pairing text printed by the agent.
bool remoteListDrives(const std::string& host, uint16_t port, const std::string& tokenText,
                      std::vector<DriveEntry>& drives, std::string& err);

// Parse "remote://host:port/diskN" (also accepts bare "host:port/diskN").
// Token never travels inside the URI — it stays in the connect dialog memory.
struct RemoteUri {
    std::string host;
    uint16_t port = 0;
    uint32_t diskIndex = 0;
};
bool parseRemoteUri(const std::string& uri, RemoteUri& out);

} // namespace remote

// Open disk `diskIndex` on the agent at host:port as a streaming read-only
// byte source. Reads are cached in 1 MiB LRU blocks; transport failures
// trigger a single transparent reconnect + retry.
std::unique_ptr<ByteSource> openRemoteByteSource(const std::string& host, uint16_t port,
                                                 uint32_t diskIndex, const std::string& tokenText,
                                                 std::string& err);

// The same remote disk as a VirtualVolume so the scan/recovery plumbing can
// treat it exactly like an assembled RAID set (setRaidBackend path) — no
// per-call-site remote branches anywhere in the facade.
std::shared_ptr<VirtualVolume> openRemoteVolume(const std::string& host, uint16_t port,
                                                uint32_t diskIndex, const std::string& tokenText,
                                                std::string& err);

} // namespace byteback
