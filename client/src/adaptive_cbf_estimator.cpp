#include "agent/adaptive_cbf_estimator.hpp"

#include <algorithm>
#include <cmath>

namespace sentinel_agent {

AdaptiveCbfEstimator::AdaptiveCbfEstimator(double forgetting_factor) noexcept
    : lambda_(std::clamp(forgetting_factor, 0.90, 0.9999)) {}

void AdaptiveCbfEstimator::rls_scalar_step(double phi, double y, double lambda,
                                           double& theta, double& cov) noexcept {
    if (!std::isfinite(phi) || !std::isfinite(y) || std::abs(phi) < 1e-4) {
        return;
    }
    const double denom = lambda + phi * cov * phi;
    if (denom <= 1e-9) return;
    const double gain = (cov * phi) / denom;
    const double innovation = y - phi * theta;
    theta = std::clamp(theta + gain * innovation, 0.80, 1.15);
    cov = std::clamp((1.0 - gain * phi) * cov / lambda, 1e-4, 2.0);
}

void AdaptiveCbfEstimator::update_benign(double temp_c, double d_temp_dt,
                                         double pressure_psi, double d_pressure_dt,
                                         double vibration_rpm, double d_vibration_dt) noexcept {
    if (!std::isfinite(temp_c) || !std::isfinite(d_temp_dt) ||
        !std::isfinite(pressure_psi) || !std::isfinite(d_pressure_dt) ||
        !std::isfinite(vibration_rpm) || !std::isfinite(d_vibration_dt)) {
        return;
    }

    // Normalized physical subsystem regressors and innovation observations
    const double phi_t = std::max(0.10, (temp_c - 25.0) / 100.0);
    const double y_t = phi_t - (d_temp_dt / 40.0);

    const double phi_p = std::max(0.10, pressure_psi / 150.0);
    const double y_p = phi_p - (d_pressure_dt / 60.0);

    const double phi_v = std::max(0.10, vibration_rpm / 2800.0);
    const double y_v = phi_v - (d_vibration_dt / 800.0);

    std::lock_guard<std::mutex> lock(mu_);
    rls_scalar_step(phi_t, y_t, lambda_, theta_t_, cov_t_);
    rls_scalar_step(phi_p, y_p, lambda_, theta_p_, cov_p_);
    rls_scalar_step(phi_v, y_v, lambda_, theta_v_, cov_v_);
    ++updates_;
}

AdaptiveCbfTelemetry AdaptiveCbfEstimator::snapshot() const noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    AdaptiveCbfTelemetry t;
    t.theta_thermal = theta_t_;
    t.theta_pressure = theta_p_;
    t.theta_vibration = theta_v_;
    t.wear_psi = std::clamp(std::min({theta_t_, theta_p_, theta_v_}), 0.80, 1.10);
    t.adapted_alpha = std::clamp(0.5 * t.wear_psi, 0.25, 0.85);
    t.cov_trace = cov_t_ + cov_p_ + cov_v_;
    t.benign_updates = updates_;
    return t;
}

void AdaptiveCbfEstimator::reset() noexcept {
    std::lock_guard<std::mutex> lock(mu_);
    theta_t_ = theta_p_ = theta_v_ = 1.0;
    cov_t_ = cov_p_ = cov_v_ = 1.0;
    updates_ = 0;
}

} // namespace sentinel_agent