#pragma once

#include <cstdint>
#include <span>
#include <string>

#include "agent/adaptive_cbf_estimator.hpp"
#include "agent/multimodal_vibration_sentry.hpp"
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
    double wear_psi = 1.0;
    double adapted_alpha = 0.5;
};

class CpsGuardHub {
public:
    CpsGuardHub() = default;

    [[nodiscard]] GuardVerdict inspect_modbus(std::span<const uint8_t> frame);
    [[nodiscard]] GuardVerdict inspect_iec104(std::span<const uint8_t> frame);
    [[nodiscard]] GuardVerdict inspect_s7comm(std::span<const uint8_t> frame);
    [[nodiscard]] GuardVerdict inspect_ccsds(std::span<const uint8_t> frame);
    [[nodiscard]] GuardVerdict inspect_gtpu(std::span<const uint8_t> udp_payload);
    [[nodiscard]] GuardVerdict inspect_ethercat(std::span<const uint8_t> l2_payload);
    [[nodiscard]] GuardVerdict inspect_canfd(std::span<const uint8_t> can_frame);
    [[nodiscard]] GuardVerdict inspect_shm_motion(std::span<const uint8_t> shm_payload);
    [[nodiscard]] GuardVerdict inspect_rtsp_onvif(std::span<const uint8_t> payload);
    [[nodiscard]] GuardVerdict inspect_shm_vision(std::span<const uint8_t> shm_payload);

    // Feature 3.3: Multimodal Acoustic & Physical Vibration Sentry (1D Spectral FNO)
    [[nodiscard]] inline VibrationFnoVerdict inspect_multimodal_vibration(
        const ShmAcousticVibrationFrame& frame) const noexcept {
        return MultimodalVibrationSentry::analyze_window(frame);
    }

    // Static Nagumo CBF gate aligned with ics_guard::defense::CbfSafetyLimits
    [[nodiscard]] CbfVerdict evaluate_plant_cbf(
        const PlantCbfState& state,
        const ics_guard::defense::CbfSafetyLimits& limits = {}) const noexcept;

    // Feature 3.2: Online RLS-adapted Nagumo CBF gate h_t(x) = ((T_max - T) / T_max) * psi(wear)
    [[nodiscard]] CbfVerdict evaluate_plant_cbf_adaptive(
        const PlantCbfState& state,
        bool allow_benign_learning = false,
        const ics_guard::defense::CbfSafetyLimits& base_limits = {}) noexcept;

    [[nodiscard]] AdaptiveCbfTelemetry adaptive_cbf_telemetry() const noexcept;

    void reset_all_airgaps() noexcept;

private:
    ics_guard::pipeline::GuardEngine ics_engine_;
    ccsds_guard::pipeline::GuardEngine ccsds_engine_;
    net_guard::pipeline::GuardEngine net_engine_;
    motion_guard::pipeline::GuardEngine motion_engine_;
    vision_guard::pipeline::GuardEngine vision_engine_;
    AdaptiveCbfEstimator rls_estimator_;
};

} // namespace sentinel_agent