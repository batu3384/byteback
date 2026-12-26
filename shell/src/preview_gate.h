#ifndef BYTEBACK_PREVIEW_GATE_H
#define BYTEBACK_PREVIEW_GATE_H

#include <atomic>
#include <cstdint>
#include <mutex>
#include <shared_mutex>
#include <utility>

struct bb_scan_session;

namespace byteback::shell {

// Shared by the scan controller, preview providers, hex inspector, report
// exporter, and audio player. The controller binds/unbinds the live session
// pointer through this gate so any background read holds a SessionReadLease
// (shared_lock) and checks isCancelled() between chunks. unbind() raises
// cancelled BEFORE waiting for unique_lock, guaranteeing in-flight readers
// abort immediately rather than stalling session teardown.
struct PreviewGate {
    std::shared_mutex mutex;
    bb_scan_session* session = nullptr;
    uint64_t sessionToken = 0;
    std::atomic<bool> cancelled{false};

    struct SessionReadLease {
        SessionReadLease() = default;
        explicit SessionReadLease(PreviewGate& gate)
            : gate_(&gate)
            , lock_(gate.mutex)
        {
        }

        SessionReadLease(const SessionReadLease&) = delete;
        SessionReadLease& operator=(const SessionReadLease&) = delete;

        SessionReadLease(SessionReadLease&& other) noexcept
            : gate_(other.gate_)
            , lock_(std::move(other.lock_))
        {
            other.gate_ = nullptr;
        }

        SessionReadLease& operator=(SessionReadLease&& other) noexcept
        {
            if (this != &other) {
                gate_ = other.gate_;
                lock_ = std::move(other.lock_);
                other.gate_ = nullptr;
            }
            return *this;
        }

        bb_scan_session* session() const noexcept
        {
            return (gate_ != nullptr && lock_.owns_lock()) ? gate_->session : nullptr;
        }

        uint64_t token() const noexcept
        {
            return (gate_ != nullptr && lock_.owns_lock()) ? gate_->sessionToken : 0;
        }

        bool isCancelled() const noexcept
        {
            return gate_ == nullptr || !lock_.owns_lock() ||
                   gate_->cancelled.load(std::memory_order_acquire);
        }

        bool valid() const noexcept
        {
            return session() != nullptr && !isCancelled();
        }

        void release()
        {
            if (lock_.owns_lock()) {
                lock_.unlock();
            }
            gate_ = nullptr;
        }

    private:
        const PreviewGate* gate_ = nullptr;
        std::shared_lock<std::shared_mutex> lock_;
    };

    void bind(bb_scan_session* s)
    {
        std::unique_lock<std::shared_mutex> lock(mutex);
        session = s;
        cancelled.store(false, std::memory_order_release);
        ++sessionToken;
    }

    void unbind()
    {
        cancelled.store(true, std::memory_order_release);
        std::unique_lock<std::shared_mutex> lock(mutex);
        session = nullptr;
        ++sessionToken;
    }

    SessionReadLease acquire()
    {
        return SessionReadLease(*this);
    }
};

using SessionReadLease = PreviewGate::SessionReadLease;

} // namespace byteback::shell

#endif // BYTEBACK_PREVIEW_GATE_H
