#pragma once

#include <cstdint>
#include <memory>
#include <span>
#include <string>

#include "agent/adaptive_cbf_estimator.hpp"
#include "ics_guard/ics_guard.hpp"
#include "ccsds_guard/ccsds_guard.hpp"
#include "net_guard/net_guard.hpp"
#include "motion_guard/motion_guard.hpp"
#include "vision_guard/vision_guard.hpp"

namespace sentinel_agent {

struct GuardVerdict {
    bool allowed = true;
    int raw_status_code = 0;
    bool airgap_tripped = false;
    double latency_us = 0.0;
    std::string guard_domain;
    std::string detail;
};

struct PlantCbfState {
    double temp_c = 65.0;
    double pressure_psi = 80.0;
    double vibration = 600.0;
    double d_temp_dt = 0.0;
    double d_pressure_dt = 0.0;
    double d_vibration_dt = 0.0;
};

struct CbfVerdict {
    bool safe = true;
    double h_margin = 1.0;
    double lie_constraint = 1.0;
    double latency_us = 0.0;
    std::string violated_bound;

    // Feature 3.2: Online parameter identification & adaptive tracking metrics
    bool adaptive = false;
    double wear_factor = 1.0;
    double adaptive_alpha = 0.50;
    double estimated_alpha_th = 0.15;
};

class CpsGuardHub {
public:
    CpsGuardHub();

    [[nodiscard]] GuardVerdict inspect_modbus(std::span<const uint8_t> frame);
    [[nodiscard]] GuardVerdict inspect_iec104(std::span<const uint8_t> frame);
    [[nodiscard]] GuardVerdict inspect_s7comm(std::span<const uint8_t> frame);
    [[nodiscard]] GuardVerdict inspect_ccsds(std::span<const uint8_t> frame);
    [[nodiscard]] GuardVerdict inspect_gtpu(std::span<const uint8_t> udp_payload);
    [[nodiscard]] GuardVerdict inspect_ethercat(std::span<const uint8_t> l2_payload);
    [[nodiscard]] GuardVerdict inspect_canfd(std::span<const uint8_t> can_frame);
    [[nodiscard]] GuardVerdict inspect_rtsp_onvif(std::span<const uint8_t> payload);
    [[nodiscard]] GuardVerdict inspect_shm_vision(std::span<const uint8_t> shm_payload);

    // Static baseline Nagumo CBF gate aligned with ics_guard::defense::CbfSafetyLimits
    [[nodiscard]] CbfVerdict evaluate_plant_cbf(
        const PlantCbfState& state,
        const ics_guard::defense::CbfSafetyLimits& limits = {}) const noexcept;

    // Feature 3.2: Online Recursive Plant Parameter Identification & Adaptive Barrier Boundaries
    [[nodiscard]] CbfVerdict evaluate_plant_cbf_adaptive(
        const PlantCbfState& state,
        double heater_u = 0.45,
        double pump_u = 0.55,
        double valve_u = 0.50,
        double dt_sec = 0.1) noexcept;

    [[nodiscard]] AdaptiveCbfEstimator& adaptive_estimator() noexcept { return *estimator_; }
    void reset_all_airgaps() noexcept;

private:
    ics_guard::pipeline::GuardEngine ics_engine_;
    ccsds_guard::pipeline::GuardEngine ccsds_engine_;
    net_guard::pipeline::GuardEngine net_engine_;
    motion_guard::pipeline::GuardEngine motion_engine_;
    vision_guard::pipeline::GuardEngine vision_engine_;

    std::unique_ptr<AdaptiveCbfEstimator> estimator_;
};

} // namespace sentinel_agent