#include "agent/cps_guard_hub.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <type_traits>

namespace sentinel_agent {

namespace {
template <typename S>
inline int extract_status_code(const S& s) noexcept {
    if constexpr (std::is_enum_v<S> || std::is_integral_v<S>) {
        return static_cast<int>(s);
    } else if constexpr (requires { s.code; }) {
        return static_cast<int>(s.code);
    } else if constexpr (requires { s.status; }) {
        return static_cast<int>(s.status);
    } else if constexpr (requires { s.allowed; }) {
        return s.allowed ? 0 : 1;
    } else {
        return 0;
    }
}
} // namespace

GuardVerdict CpsGuardHub::inspect_modbus(std::span<const uint8_t> frame) {
    const auto t0 = std::chrono::steady_clock::now();
    const auto st = ics_engine_.process_modbus(frame);
    const auto t1 = std::chrono::steady_clock::now();
    const int code = extract_status_code(st);
    const bool trip = ics_engine_.is_airgap_tripped();
    return {(code == 0 && !trip), code, trip,
            std::chrono::duration<double, std::micro>(t1 - t0).count(),
            "ics-guard:modbus", code == 0 ? "PASS" : "BLOCKED_MODBUS"};
}

GuardVerdict CpsGuardHub::inspect_iec104(std::span<const uint8_t> frame) {
    const auto t0 = std::chrono::steady_clock::now();
    const auto st = ics_engine_.process_iec104(frame);
    const auto t1 = std::chrono::steady_clock::now();
    const int code = extract_status_code(st);
    const bool trip = ics_engine_.is_airgap_tripped();
    return {(code == 0 && !trip), code, trip,
            std::chrono::duration<double, std::micro>(t1 - t0).count(),
            "ics-guard:iec104", code == 0 ? "PASS" : "BLOCKED_IEC104"};
}

GuardVerdict CpsGuardHub::inspect_s7comm(std::span<const uint8_t> frame) {
    const auto t0 = std::chrono::steady_clock::now();
    const auto st = ics_engine_.process_s7comm(frame);
    const auto t1 = std::chrono::steady_clock::now();
    const int code = extract_status_code(st);
    const bool trip = ics_engine_.is_airgap_tripped();
    return {(code == 0 && !trip), code, trip,
            std::chrono::duration<double, std::micro>(t1 - t0).count(),
            "ics-guard:s7comm", code == 0 ? "PASS" : "BLOCKED_S7COMM"};
}

GuardVerdict CpsGuardHub::inspect_ccsds(std::span<const uint8_t> frame) {
    const auto t0 = std::chrono::steady_clock::now();
    const auto st = ccsds_engine_.process_ccsds_frame(frame);
    const auto t1 = std::chrono::steady_clock::now();
    const int code = extract_status_code(st);
    const bool trip = ccsds_engine_.is_airgap_tripped();
    return {(code == 0 && !trip), code, trip,
            std::chrono::duration<double, std::micro>(t1 - t0).count(),
            "ccsds-guard:tc", code == 0 ? "PASS" : "BLOCKED_CCSDS"};
}

GuardVerdict CpsGuardHub::inspect_gtpu(std::span<const uint8_t> udp_payload) {
    const auto t0 = std::chrono::steady_clock::now();
    const auto st = net_engine_.process_gtpu(udp_payload);
    const auto t1 = std::chrono::steady_clock::now();
    const int code = extract_status_code(st);
    const bool trip = net_engine_.is_airgap_tripped();
    return {(code == 0 && !trip), code, trip,
            std::chrono::duration<double, std::micro>(t1 - t0).count(),
            "net-guard:5g-gtpu", code == 0 ? "PASS" : "BLOCKED_GTPU"};
}

GuardVerdict CpsGuardHub::inspect_ethercat(std::span<const uint8_t> l2_payload) {
    const auto t0 = std::chrono::steady_clock::now();
    const auto st = motion_engine_.process_ethercat_l2(l2_payload);
    const auto t1 = std::chrono::steady_clock::now();
    const int code = extract_status_code(st);
    const bool trip = motion_engine_.is_airgap_tripped();
    return {(code == 0 && !trip), code, trip,
            std::chrono::duration<double, std::micro>(t1 - t0).count(),
            "motion-guard:ethercat", code == 0 ? "PASS" : "BLOCKED_ETHERCAT"};
}

GuardVerdict CpsGuardHub::inspect_canfd(std::span<const uint8_t> can_frame) {
    const auto t0 = std::chrono::steady_clock::now();
    const auto st = motion_engine_.process_canfd(can_frame);
    const auto t1 = std::chrono::steady_clock::now();
    const int code = extract_status_code(st);
    const bool trip = motion_engine_.is_airgap_tripped();
    return {(code == 0 && !trip), code, trip,
            std::chrono::duration<double, std::micro>(t1 - t0).count(),
            "motion-guard:canfd", code == 0 ? "PASS" : "BLOCKED_CANFD"};
}

GuardVerdict CpsGuardHub::inspect_shm_motion(std::span<const uint8_t> shm_payload) {
    const auto t0 = std::chrono::steady_clock::now();
    const auto st = motion_guard::protocols::ShmMotionValidator::validate_slot(shm_payload);
    const auto t1 = std::chrono::steady_clock::now();
    const int code = extract_status_code(st);
    return {(code == 0), code, false,
            std::chrono::duration<double, std::micro>(t1 - t0).count(),
            "motion-guard:shm-motion", code == 0 ? "PASS" : "BLOCKED_SHM_MOTION"};
}

GuardVerdict CpsGuardHub::inspect_rtsp_onvif(std::span<const uint8_t> payload) {
    const auto t0 = std::chrono::steady_clock::now();
    const auto st = vision_engine_.process_rtsp_onvif(payload, false);
    const auto t1 = std::chrono::steady_clock::now();
    const int code = extract_status_code(st);
    const bool trip = vision_engine_.is_airgap_tripped();
    return {(code == 0 && !trip), code, trip,
            std::chrono::duration<double, std::micro>(t1 - t0).count(),
            "vision-guard:rtsp", code == 0 ? "PASS" : "BLOCKED_RTSP"};
}

GuardVerdict CpsGuardHub::inspect_shm_vision(std::span<const uint8_t> shm_payload) {
    const auto t0 = std::chrono::steady_clock::now();
    const auto st = vision_engine_.process_shm_vision(shm_payload);
    const auto t1 = std::chrono::steady_clock::now();
    const int code = extract_status_code(st);
    const bool trip = vision_engine_.is_airgap_tripped();
    return {(code == 0 && !trip), code, trip,
            std::chrono::duration<double, std::micro>(t1 - t0).count(),
            "vision-guard:shm-privacy", code == 0 ? "PASS" : "BLOCKED_SHM_PRIVACY"};
}

VibrationFnoVerdict CpsGuardHub::inspect_multimodal_vibration(
    const ShmAcousticVibrationFrame& frame) const noexcept {
    return MultimodalVibrationSentry::analyze_window(frame);
}

CbfVerdict CpsGuardHub::evaluate_plant_cbf(
    const PlantCbfState& state,
    const ics_guard::defense::CbfSafetyLimits& limits) const noexcept {
    const auto t0 = std::chrono::steady_clock::now();
    CbfVerdict out;

    if (!std::isfinite(state.temp_c) || !std::isfinite(state.pressure_psi) || !std::isfinite(state.vibration)) {
        out.safe = false;
        out.h_margin = -1.0;
        out.lie_constraint = -1.0;
        out.violated_bound = "NON_FINITE_SENSOR_IEEE754";
        out.latency_us = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count();
        return out;
    }

    const double h_t = (limits.max_temp_c - state.temp_c) / limits.max_temp_c;
    const double h_p = (limits.max_pressure_psi - state.pressure_psi) / limits.max_pressure_psi;
    const double h_v = (limits.max_vibration - state.vibration) / limits.max_vibration;

    const double dh_t = -state.d_temp_dt / limits.max_temp_c;
    const double dh_p = -state.d_pressure_dt / limits.max_pressure_psi;
    const double dh_v = -state.d_vibration_dt / limits.max_vibration;

    const double nag_t = dh_t + limits.nagumo_alpha * h_t;
    const double nag_p = dh_p + limits.nagumo_alpha * h_p;
    const double nag_v = dh_v + limits.nagumo_alpha * h_v;

    out.h_margin = std::min({h_t, h_p, h_v});
    out.lie_constraint = std::min({nag_t, nag_p, nag_v});
    out.safe = (out.h_margin > 0.0) && (out.lie_constraint >= 0.0);
    out.adapted_alpha = limits.nagumo_alpha;

    if (!out.safe) {
        if (h_t <= 0.0 || nag_t < 0.0) out.violated_bound = "THERMAL_LIMIT_120C";
        else if (h_p <= 0.0 || nag_p < 0.0) out.violated_bound = "PRESSURE_LIMIT_150PSI";
        else out.violated_bound = "VIBRATION_LIMIT_2800RPM";
    }
    out.latency_us = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count();
    return out;
}

CbfVerdict CpsGuardHub::evaluate_plant_cbf_adaptive(
    const PlantCbfState& state,
    bool allow_benign_learning,
    const ics_guard::defense::CbfSafetyLimits& base_limits) noexcept {
    const auto t0 = std::chrono::steady_clock::now();
    CbfVerdict out;

    if (!std::isfinite(state.temp_c) || !std::isfinite(state.pressure_psi) || !std::isfinite(state.vibration)) {
        out.safe = false;
        out.h_margin = -1.0;
        out.lie_constraint = -1.0;
        out.violated_bound = "NON_FINITE_SENSOR_IEEE754";
        out.latency_us = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count();
        return out;
    }

    const auto rls = rls_estimator_.snapshot();
    const double psi = rls.wear_psi;
    const double alpha_t = std::clamp(base_limits.nagumo_alpha * psi, 0.25, 0.85);

    const double h_t = ((base_limits.max_temp_c - state.temp_c) / base_limits.max_temp_c) * psi;
    const double h_p = ((base_limits.max_pressure_psi - state.pressure_psi) / base_limits.max_pressure_psi) * psi;
    const double h_v = ((base_limits.max_vibration - state.vibration) / base_limits.max_vibration) * psi;

    const double dh_t = (-state.d_temp_dt / base_limits.max_temp_c) * psi;
    const double dh_p = (-state.d_pressure_dt / base_limits.max_pressure_psi) * psi;
    const double dh_v = (-state.d_vibration_dt / base_limits.max_vibration) * psi;

    const double nag_t = dh_t + alpha_t * h_t;
    const double nag_p = dh_p + alpha_t * h_p;
    const double nag_v = dh_v + alpha_t * h_v;

    out.h_margin = std::min({h_t, h_p, h_v});
    out.lie_constraint = std::min({nag_t, nag_p, nag_v});
    out.safe = (out.h_margin > 0.0) && (out.lie_constraint >= 0.0);
    out.wear_psi = psi;
    out.adapted_alpha = alpha_t;

    if (!out.safe) {
        if (h_t <= 0.0 || nag_t < 0.0) out.violated_bound = "ADAPTIVE_THERMAL_LIMIT_120C";
        else if (h_p <= 0.0 || nag_p < 0.0) out.violated_bound = "ADAPTIVE_PRESSURE_LIMIT_150PSI";
        else out.violated_bound = "ADAPTIVE_VIBRATION_LIMIT_2800RPM";
    } else if (allow_benign_learning) {
        rls_estimator_.update_benign(
            state.temp_c, state.d_temp_dt,
            state.pressure_psi, state.d_pressure_dt,
            state.vibration, state.d_vibration_dt);
    }

    out.latency_us = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count();
    return out;
}

AdaptiveCbfTelemetry CpsGuardHub::adaptive_cbf_telemetry() const noexcept {
    return rls_estimator_.snapshot();
}

void CpsGuardHub::reset_all_airgaps() noexcept {
    ics_engine_.reset_airgap();
    ccsds_engine_.reset_tripwire();
    net_engine_.reset_airgap();
    motion_engine_.reset_airgap();
    vision_engine_.reset_airgap();
}

} // namespace sentinel_agent