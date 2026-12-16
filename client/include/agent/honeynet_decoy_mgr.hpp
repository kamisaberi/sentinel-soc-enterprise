#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <thread>
#include <vector>

namespace sentinel_agent {

struct HoneyNetHit {
    std::string attacker_ip;
    uint16_t decoy_port = 0;
    std::string decoy_service;
    std::string sample_payload;
    float shannon_entropy = 0.0f;
};

class HoneyNetDecoyMgr {
public:
    using HitCallback = std::function<void(const HoneyNetHit&)>;

    HoneyNetDecoyMgr() = default;
    ~HoneyNetDecoyMgr();

    bool start_decoy(uint16_t port, const std::string& service_name, const std::string& banner, HitCallback cb);
    void stop_all();
    [[nodiscard]] uint64_t total_lures() const { return total_lures_.load(std::memory_order_relaxed); }

private:
    static float compute_shannon_entropy(const std::string& data);

    std::atomic<bool> running_{false};
    std::atomic<uint64_t> total_lures_{0};
    std::vector<int> listen_fds_;
    std::vector<std::thread> threads_;
};

} // namespace sentinel_agent
