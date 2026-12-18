#include "agent/adaptive_cbf_estimator.hpp"

#include <algorithm>
#include <cmath>

namespace sentinel_agent {

namespace {
double clamp_val(double val, double low, double high) noexcept {
    return std::max(low, std::min(high, val));
}
} // namespace

AdaptiveCbfEstimator::AdaptiveCbfEstimator(double forgetting_factor)
    : lambda_(clamp_val(forgetting_factor, 0.95, 0.9999)) {}

void AdaptiveCbfEstimator::update_observation(double temp_c, double d_temp_dt,
                                              double pressure_psi, double d_pressure_dt,
                                              double vibration_rpm, double d_vibration_dt,
                                              double heater_u, double pump_u, double valve_u,
                                              double dt_sec) noexcept {
    if (!std::isfinite(temp_c) || !std::isfinite(pressure_psi) || !std::isfinite(vibration_rpm) ||
        !std::isfinite(d_temp_dt) || !std::isfinite(d_pressure_dt) || !std::isfinite(d_vibration_dt)) {
        return;
    }

    std::lock_guard<std::mutex> lock(mu_);

    // 1. Channel 0: Thermal parameter identification: dT/dt = 18.0*u1 - 1.5*u3 - alpha*(T - 25.0)*(0.6 + u2)
    const double phi_th = (temp_c - 25.0) * (0.6 + pump_u);
    const double y_th = 18.0 * heater_u - 1.5 * valve_u - d_temp_dt;
    if (std::abs(phi_th) > 0.5) {
        const double denom_th = lambda_ + P_[0] * phi_th * phi_th;
        if (denom_th > 1e-9) {
            const double K_th = (P_[0] * phi_th) / denom_th;
            theta_[0] += K_th * (y_th - phi_th * theta_[0]);
            P_[0] = (1.0 / lambda_) * (1.0 - K_th * phi_th) * P_[0];
            theta_[0] = clamp_val(theta_[0], 0.04, 0.40);
            P_[0] = clamp_val(P_[0], 0.001, 500.0);
        }
    }

    // 2. Channel 1: Pressure parameter identification: dP/dt = 60.0*u2 - 65.0*u3*sqrt(P/80) - beta*(P - 80.0)
    const double phi_pr = (pressure_psi - 80.0);
    const double y_pr = 60.0 * pump_u - 65.0 * valve_u * std::sqrt(std::max(1.0, pressure_psi) / 80.0) +
                        0.35 * (temp_c - 64.5) - d_pressure_dt;
    if (std::abs(phi_pr) > 1.0) {
        const double denom_pr = lambda_ + P_[1] * phi_pr * phi_pr;
        if (denom_pr > 1e-9) {
            const double K_pr = (P_[1] * phi_pr) / denom_pr;
            theta_[1] += K_pr * (y_pr - phi_pr * theta_[1]);
            P_[1] = (1.0 / lambda_) * (1.0 - K_pr * phi_pr) * P_[1];
            theta_[1] = clamp_val(theta_[1], 0.02, 0.35);
            P_[1] = clamp_val(P_[1], 0.001, 500.0);
        }
    }

    // 3. Channel 2: Mechanical vibration damping: dV/dt = 1400.0*u2 - gamma*V
    const double phi_vib = vibration_rpm;
    const double y_vib = 1400.0 * pump_u + 4.0 * std::max(0.0, temp_c - 85.0) - d_vibration_dt;
    if (std::abs(phi_vib) > 50.0) {
        const double denom_vib = lambda_ + P_[2] * phi_vib * phi_vib;
        if (denom_vib > 1e-9) {
            const double K_vib = (P_[2] * phi_vib) / denom_vib;
            theta_[2] += K_vib * (y_vib - phi_vib * theta_[2]);
            P_[2] = (1.0 / lambda_) * (1.0 - K_vib * phi_vib) * P_[2];
            theta_[2] = clamp_val(theta_[2], 0.40, 3.50);
            P_[2] = clamp_val(P_[2], 0.001, 500.0);
        }
    }

    ++samples_;
}

AdaptiveNagumoLimits AdaptiveCbfEstimator::compute_adaptive_limits() const noexcept {
    std::lock_guard<std::mutex> lock(mu_);

    // Compute equipment wear deviation based on loss of thermal dissipation & increased mechanical friction
    const double d_th = (kTheta0[0] - theta_[0]) / kTheta0[0];
    const double d_vib = (theta_[2] - kTheta0[2]) / kTheta0[2];
    const double delta_wear = std::max(0.0, 0.65 * d_th + 0.35 * d_vib);

    const double psi_wear = clamp_val(1.0 - 0.15 * delta_wear, 0.78, 1.15);
    const double alpha_ratio = clamp_val(theta_[0] / kTheta0[0], 0.40, 1.60);
    const double nagumo_alpha = clamp_val(0.50 * alpha_ratio, 0.22, 0.85);

    AdaptiveNagumoLimits limits;
    limits.max_temp_c = clamp_val(120.0 * psi_wear, 108.0, 125.0);
    limits.max_pressure_psi = clamp_val(150.0 * psi_wear, 130.0, 160.0);
    limits.max_vibration = clamp_val(2800.0 * (2.0 - psi_wear), 2400.0, 3300.0);
    limits.nagumo_alpha = nagumo_alpha;
    limits.wear_factor = psi_wear;
    return limits;
}

PlantParameterState AdaptiveCbfEstimator::snapshot() const noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    const auto lim = compute_adaptive_limits();

    PlantParameterState st;
    st.alpha_thermal = theta_[0];
    st.beta_pressure = theta_[1];
    st.gamma_friction = theta_[2];
    st.covariance_trace = P_[0] + P_[1] + P_[2];
    st.wear_factor = lim.wear_factor;
    st.sample_count = samples_;
    return st;
}

void AdaptiveCbfEstimator::reset() noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    theta_ = kTheta0;
    P_ = {100.0, 100.0, 100.0};
    samples_ = 0;
}

} // namespace sentinel_agent