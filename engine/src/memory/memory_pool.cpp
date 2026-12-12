#include "byteback_memory.h"

#include <algorithm>
#include <cstring> // CA-056: std::memset — MSVC pulled it in transitively, g++ does not

namespace byteback {

void BufferDeleter::operator()(std::vector<uint8_t>* ptr) const {
    if (ptr) {
        MemoryPool::getInstance().releaseBuffer(ptr);
    }
}

MemoryPool& MemoryPool::getInstance() {
    static MemoryPool instance;
    return instance;
}

MemoryPool::MemoryPool() {}

MemoryPool::~MemoryPool() {
    std::lock_guard<std::mutex> lock(m_mutex);
    for (auto buf : m_allAllocated) {
        delete buf;
    }
    m_allAllocated.clear();
    m_availableBuffers.clear();
}

PoolBufferPtr MemoryPool::acquireBuffer(size_t size) {
    std::lock_guard<std::mutex> lock(m_mutex);
    
    // Find a buffer that is large enough using multimap (O(log N))
    auto it = m_availableBuffers.lower_bound(size);
    if (it != m_availableBuffers.end()) {
        auto buf = it->second;
        m_availableBuffers.erase(it);
        buf->resize(size);
        return PoolBufferPtr(buf, BufferDeleter());
    }

    // No suitable buffer found, allocate a new one (sector-aligned for raw Windows I/O)
    auto buf = new std::vector<uint8_t>(size);
    m_allAllocated.push_back(buf);
    return PoolBufferPtr(buf, BufferDeleter());
}

void MemoryPool::releaseBuffer(std::vector<uint8_t>* buffer) {
    if (!buffer) return;
    // Zero outside the mutex so parallel workers don't stall behind a 16 MiB memset.
    if (!buffer->empty()) {
        std::memset(buffer->data(), 0, buffer->size());
    }
    constexpr size_t kMaxPooledBytes = 128u * 1024u * 1024u;
    std::vector<uint8_t>* toDelete = nullptr;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        size_t pooledBytes = 0;
        for (const auto& kv : m_availableBuffers) pooledBytes += kv.first;
        if (pooledBytes + buffer->capacity() > kMaxPooledBytes) {
            auto it = std::find(m_allAllocated.begin(), m_allAllocated.end(), buffer);
            if (it != m_allAllocated.end()) m_allAllocated.erase(it);
            toDelete = buffer;
        } else {
            m_availableBuffers.insert({buffer->capacity(), buffer});
        }
    }
    delete toDelete;
}

} // namespace byteback
