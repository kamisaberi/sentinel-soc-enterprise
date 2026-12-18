#pragma once

#include <cstdint>
#include <mutex>

namespace sentinel_agent {

struct AdaptiveCbfTelemetry {
    double theta_thermal = 1.0;
    double theta_pressure = 1.0;
    double theta_vibration = 1.0;
    double wear_psi = 1.0;
    double adapted_alpha = 0.5;
    double cov_trace = 3.0;
    uint64_t benign_updates = 0;
};

class AdaptiveCbfEstimator {
public:
    explicit AdaptiveCbfEstimator(double forgetting_factor = 0.985) noexcept;

    // Updates RLS parameter identification strictly from verified benign plant states
    void update_benign(double temp_c, double d_temp_dt,
                       double pressure_psi, double d_pressure_dt,
                       double vibration_rpm, double d_vibration_dt) noexcept;

    [[nodiscard]] AdaptiveCbfTelemetry snapshot() const noexcept;
    void reset() noexcept;

private:
    static void rls_scalar_step(double phi, double y, double lambda,
                                double& theta, double& cov) noexcept;

    double lambda_;
    mutable std::mutex mu_;
    double theta_t_ = 1.0;
    double theta_p_ = 1.0;
    double theta_v_ = 1.0;
    double cov_t_ = 1.0;
    double cov_p_ = 1.0;
    double cov_v_ = 1.0;
    uint64_t updates_ = 0;
};

} // namespace sentinel_agent