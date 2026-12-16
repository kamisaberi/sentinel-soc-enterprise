#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <optional>

namespace soc_common {

template <typename T, std::size_t CapacityPow2>
class SpscRingBuffer {
    static_assert((CapacityPow2 & (CapacityPow2 - 1)) == 0, "CapacityPow2 must be power of two");

public:
    bool try_push(const T& item) noexcept {
        const std::size_t h = head_.load(std::memory_order_relaxed);
        const std::size_t next = (h + 1) & (CapacityPow2 - 1);
        if (next == tail_.load(std::memory_order_acquire)) {
            return false;
        }
        buf_[h] = item;
        head_.store(next, std::memory_order_release);
        return true;
    }

    std::optional<T> try_pop() noexcept {
        const std::size_t t = tail_.load(std::memory_order_relaxed);
        if (t == head_.load(std::memory_order_acquire)) {
            return std::nullopt;
        }
        T item = buf_[t];
        tail_.store((t + 1) & (CapacityPow2 - 1), std::memory_order_release);
        return item;
    }

private:
    std::array<T, CapacityPow2> buf_{};
    alignas(64) std::atomic<std::size_t> head_{0};
    alignas(64) std::atomic<std::size_t> tail_{0};
};

} // namespace soc_common
