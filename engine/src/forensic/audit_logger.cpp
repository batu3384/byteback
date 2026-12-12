#include "forensic/audit_logger.h"
#include "crypto/byteback_sha256.h"
#include "recovery/path_util.h"
#include <iomanip>
#include <sstream>
#include <chrono>
#include <cstring>
#include <iostream>
#include <fstream>

#ifdef _MSC_VER
#pragma warning(disable: 4996) // disable deprecation warnings for gmtime
#endif

namespace {

std::string current_time_iso() {
    auto now = std::chrono::system_clock::now();
    auto time = std::chrono::system_clock::to_time_t(now);
    std::tm tmUtc{};
#ifdef _WIN32
    if (gmtime_s(&tmUtc, &time) != 0) return "1970-01-01T00:00:00Z";
#else
    if (!gmtime_r(&time, &tmUtc)) return "1970-01-01T00:00:00Z";
#endif
    std::stringstream ss;
    ss << std::put_time(&tmUtc, "%Y-%m-%dT%H:%M:%SZ");
    return ss.str();
}

} // namespace

namespace forensic {

namespace {

// CA-028 crash-evidence categories: a process killed mid-operation must not
// take its own evidence (recovery/wipe/BitLocker state changes) down with it,
// so these event tokens bypass the async queue and are written synchronously.
bool IsCriticalEventToken(const std::string& token) {
    return token.rfind("RECOVER", 0) == 0 || token.rfind("WIPE", 0) == 0 ||
           token.rfind("BITLOCKER", 0) == 0 || token.rfind("FILE_RECOVERED", 0) == 0;
}

// The event token is the first segment of the message, terminated by a space
// or the first pipe ("SCAN_END | scanId=3" -> "SCAN_END").
std::string EventTokenOf(const std::string& message) {
    const size_t stop = message.find_first_of(" |");
    return stop == std::string::npos ? message : message.substr(0, stop);
}

// CA-028 bridge-origin events: first token must be UPPERCASE/underscore/digit
// (machine marker, e.g. "UI_EXPORT_START"); the payload must be printable
// ASCII; overall length is capped. Returns false on any violation.
bool IsValidBridgeEvent(const std::string& event) {
    if (event.empty() || event.size() > 512) return false;
    size_t i = 0;
    for (; i < event.size() && event[i] != ' ' && event[i] != '|'; ++i) {
        const char c = event[i];
        const bool okToken = (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
        if (!okToken) return false;
    }
    if (i == 0) return false; // empty token ("| spoof", " payload") — never enters the chain
    for (; i < event.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(event[i]);
        if (c < 0x20 || c > 0x7E) return false; // control / non-ASCII rejected
    }
    return true;
}

} // namespace

AuditLogger::AuditLogger() {
    previousHash_ = std::string(64, '0');
    workerThread_ = std::thread(&AuditLogger::ProcessQueue, this);
}

AuditLogger::~AuditLogger() {
    Shutdown();
}

void AuditLogger::Initialize(const std::string& logFilePath) {
    std::lock_guard<std::mutex> lock(queueMutex_);
    if (logFile_.is_open()) {
        logFile_.close();
    }
    // The file is appended across launches: continue the chain from its last
    // link, or the verifier reports every relaunch as tampering.
    const std::filesystem::path path = byteback::utf8Path(logFilePath);
    previousHash_ = std::string(64, '0');
    bool tornTail = false;
    {
        std::ifstream in(path, std::ios::binary);
        const std::string marker = " | ChainHash: ";
        std::string line;
        while (std::getline(in, line)) {
            tornTail = in.eof(); // last line ended without a newline
            if (!line.empty() && line.back() == '\r') line.pop_back();
            const size_t pos = line.rfind(marker);
            if (pos == std::string::npos) continue;
            // The hash is the line's last field; a marker inside logged
            // content (e.g. a path) is not the chain head.
            if (pos + marker.size() + 64 != line.size()) continue;
            const std::string stored = line.substr(pos + marker.size());
            if (stored.size() == 64 && stored.find_first_not_of("0123456789abcdef") == std::string::npos) {
                previousHash_ = stored;
            }
        }
    }
    logFile_.open(path, std::ios::app);
    if (!logFile_) {
        std::cerr << "Failed to open audit log file: " << logFilePath << std::endl;
    } else if (tornTail) {
        logFile_ << "\n"; // a crash-torn tail must not swallow the next entry
    }
}

void AuditLogger::Shutdown() {
    // CA-028: drain whatever is queued before tearing the worker down — the
    // explicit teardown-side flush of the bounded queue.
    FlushPending();
    {
        std::lock_guard<std::mutex> lock(queueMutex_);
        if (stopThread_) return; // Already shut down
        stopThread_ = true;
    }
    cv_.notify_one();
    if (workerThread_.joinable()) {
        workerThread_.join();
    }
    if (logFile_.is_open()) {
        logFile_.close();
    }
}

std::string AuditLogger::CalculateSHA256(const uint8_t* data, size_t size) {
    return byteback::crypto::sha256Hex(data, size);
}

void AuditLogger::EnqueueLog(const std::string& message, bool critical) {
    // CA-028: critical (crash-evidence) entries never touch the queue — they
    // are folded into the hash chain and flushed to disk on this thread, so a
    // hard crash cannot drop them. Queue ordering yields to durability here.
    if (critical) {
        std::lock_guard<std::mutex> lock(queueMutex_);
        WriteEntryLocked(message);
        return;
    }
    {
        std::lock_guard<std::mutex> lock(queueMutex_);
        logQueue_.push({message});
    }
    cv_.notify_one();
}

void AuditLogger::FlushPending() {
    std::lock_guard<std::mutex> lock(queueMutex_);
    while (!logQueue_.empty()) {
        const LogEntry entry = std::move(logQueue_.front());
        logQueue_.pop();
        WriteEntryLocked(entry.message);
    }
}

bool AuditLogger::ConsumeBridgeRateTokenLocked() {
    const auto now = std::chrono::steady_clock::now();
    if (bridgeLastRefill_.time_since_epoch().count() == 0) {
        bridgeLastRefill_ = now;
    }
    const double elapsedSec = std::chrono::duration<double>(now - bridgeLastRefill_).count();
    if (elapsedSec > 0) {
        bridgeTokens_ = std::min(kBridgeEventBurst,
                                 bridgeTokens_ + elapsedSec * kBridgeEventsPerSecond);
        bridgeLastRefill_ = now;
    }
    if (bridgeTokens_ < 1.0) return false;
    bridgeTokens_ -= 1.0;
    return true;
}

void AuditLogger::WriteEntryLocked(const std::string& message) {
    // queueMutex_ held: serializes the hash chain between the worker thread
    // and synchronous (critical / FlushPending) writers.
    const std::string to_hash = previousHash_ + message;
    const std::string new_hash = CalculateSHA256(
        reinterpret_cast<const uint8_t*>(to_hash.c_str()), to_hash.size());

    if (logFile_.is_open()) {
        logFile_ << message << " | ChainHash: " << new_hash << "\n";
        logFile_.flush();
    }

    previousHash_ = new_hash;
}

void AuditLogger::LogDiskRead(const std::string& devicePath, uint64_t offset, uint64_t size) {
    std::stringstream ss;
    ss << "[" << current_time_iso() << "] DISK_READ | Device: " << devicePath
       << " | Offset: " << offset << " | Size: " << size;
    EnqueueLog(ss.str());
}

void AuditLogger::LogEvent(const std::string& eventMessage) {
    std::string sanitized = eventMessage;
    for (char& c : sanitized) {
        if (c == '\n' || c == '\r') c = ' ';
    }
    std::stringstream ss;
    ss << "[" << current_time_iso() << "] EVENT | " << sanitized;
    EnqueueLog(ss.str(), IsCriticalEventToken(EventTokenOf(sanitized)));
}

bool AuditLogger::LogEventFromBridge(const std::string& event) {
    if (!IsValidBridgeEvent(event)) return false;
    // CA-028 hardening: flood cap. The renderer is an untrusted audit source
    // and critical categories (WIPE_*/RECOVER_* tokens) write + flush
    // synchronously per call — an uncapped loop would grow the audit file
    // without bound and thrash the disk from the main process. Excess events
    // are REJECTED (false); the UI layer surfaces the rejection, session.log
    // remains the unlimited side channel.
    {
        std::lock_guard<std::mutex> lock(queueMutex_);
        if (!ConsumeBridgeRateTokenLocked()) return false;
    }
    // Existing line convention is "[ts] CATEGORY | payload..."; the JS origin
    // rides as the first payload segment so the chain distinguishes
    // renderer/main-process events from native ones. Spoof-proof by
    // construction: the bridge ALWAYS writes "EVENT | JS | " ahead of the
    // renderer-supplied text, so a bridge event can never mimic a native
    // "[ts] EVENT | TOKEN" line.
    std::stringstream ss;
    ss << "[" << current_time_iso() << "] EVENT | JS | " << event;
    EnqueueLog(ss.str(), IsCriticalEventToken(EventTokenOf(event)));
    return true;
}

void AuditLogger::LogFileRecovered(const std::string& filePath, const uint8_t* data, size_t size) {
    std::string hash = CalculateSHA256(data, size);
    std::stringstream ss;
    ss << "[" << current_time_iso() << "] FILE_RECOVERED | Path: " << filePath
       << " | Size: " << size << " | SHA256: " << hash;
    EnqueueLog(ss.str(), true); // recovery evidence — crash must not drop it
}

void AuditLogger::ProcessQueue() {
    while (true) {
        LogEntry event;
        {
            std::unique_lock<std::mutex> lock(queueMutex_);
            cv_.wait(lock, [this]() { return stopThread_ || !logQueue_.empty(); });

            if (stopThread_ && logQueue_.empty()) {
                break;
            }

            event = std::move(logQueue_.front());
            logQueue_.pop();
            // CA-028: hash + write under the queue mutex so concurrent
            // synchronous writers cannot fork the chain.
            WriteEntryLocked(event.message);
        }
    }
}

AuditChainVerifyResult VerifyAuditChainFile(const std::string& path) {
    AuditChainVerifyResult res;
    std::ifstream in(byteback::utf8Path(path));
    if (!in.is_open()) {
        res.detail = "open failed";
        return res;
    }
    std::string prev(64, '0');
    std::string line;
    int lineNo = 0;
    const std::string marker = " | ChainHash: ";
    while (std::getline(in, line)) {
        ++lineNo;
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        const size_t pos = line.rfind(marker);
        bool lineOk = false;
        std::string stored;
        if (pos != std::string::npos) {
            const std::string message = line.substr(0, pos);
            stored = line.substr(pos + marker.size());
            const std::string toHash = prev + message;
            const std::string expected = AuditLogger::CalculateSHA256(
                reinterpret_cast<const uint8_t*>(toHash.c_str()), toHash.size());
            lineOk = (expected == stored);
        }
        if (lineOk) {
            prev = stored;
            res.entries = lineNo;
            continue;
        }
        // Torn write vs tampering on the FINAL line: an append+flush writer
        // can leave half a message or a truncated hash, but it can NEVER
        // fabricate a complete 64-hex digest that fails verification. A
        // well-formed hash that does not verify is therefore tampering of the
        // last entry and must be reported broken — not excused as a torn tail.
        const bool malformedHash =
            pos == std::string::npos || stored.size() != 64 ||
            stored.find_first_not_of("0123456789abcdef") != std::string::npos;
        std::string next;
        if (!std::getline(in, next)) {
            if (!malformedHash) {
                res.entries = lineNo;
                res.brokenAt = lineNo;
                res.detail = "hash mismatch";
                return res;
            }
            res.ok = res.entries > 0;
            res.detail = res.ok ? "incomplete tail (writer active?)" : "incomplete tail";
            return res;
        }
        res.entries = lineNo;
        res.brokenAt = lineNo;
        res.detail = (pos == std::string::npos) ? "missing ChainHash" : "hash mismatch";
        return res;
    }
    res.ok = res.entries > 0;
    res.detail = res.ok ? "ok" : "empty";
    return res;
}

} // namespace forensic
