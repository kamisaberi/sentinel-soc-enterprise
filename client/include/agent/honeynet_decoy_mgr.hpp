#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace sentinel_agent {

struct VirtualPlantState {
    double temperature_c = 64.5;
    double pressure_psi = 82.0;
    double vibration_rpm = 620.0;
    double heater_power = 0.45;
    double pump_speed = 0.55;
    double valve_opening = 0.50;
};

struct HoneyNetHit {
    std::string attacker_ip;
    uint16_t decoy_port = 0;
    std::string decoy_service;
    std::string sample_payload;
    float shannon_entropy = 0.0f;
    uint32_t turns_entrapped = 1;
    uint8_t modbus_fc = 0;
    double virtual_temp_c = 64.5;
    double virtual_pressure_psi = 82.0;
    double virtual_vibration_rpm = 620.0;
};

class HoneyNetDecoyMgr {
public:
    using HitCallback = std::function<void(const HoneyNetHit&)>;

    HoneyNetDecoyMgr() = default;
    ~HoneyNetDecoyMgr();

    bool start_decoy(uint16_t port, const std::string& service_name, const std::string& banner, HitCallback cb);
    void stop_all();
    [[nodiscard]] uint64_t total_lures() const { return total_lures_.load(std::memory_order_relaxed); }
    [[nodiscard]] VirtualPlantState current_twin_state() const;

    // 4th-order Runge-Kutta virtual plant ODE integration (strictly isolated from physical hardware)
    static void step_plant_rk4(VirtualPlantState& st, double dt_sec);
    static std::vector<uint8_t> process_modbus_pdu(
        VirtualPlantState& st,
        const std::vector<uint8_t>& request,
        uint8_t& out_fc);

private:
    static float compute_shannon_entropy(const std::string& data);

    std::atomic<bool> running_{false};
    std::atomic<uint64_t> total_lures_{0};
    mutable std::mutex twin_mu_;
    VirtualPlantState twin_state_;
    std::vector<int> listen_fds_;
    std::vector<std::thread> threads_;
};

} // namespace sentinel_agent