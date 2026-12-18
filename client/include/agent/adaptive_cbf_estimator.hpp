#pragma once

#include <array>
#include <cstdint>
#include <mutex>
#include <string>

namespace sentinel_agent {

struct PlantParameterState {
    double alpha_thermal = 0.15;     // Heat dissipation constant
    double beta_pressure = 0.12;     // Hydraulic pressure decay rate
    double gamma_friction = 1.25;    // Mechanical damping & friction
    double covariance_trace = 300.0; // Uncertainty indicator tr(P)
    double wear_factor = 1.0;        // psi(wear) attenuation factor
    uint64_t sample_count = 0;
};

struct AdaptiveNagumoLimits {
    double max_temp_c = 120.0;
    double max_pressure_psi = 150.0;
    double max_vibration = 2800.0;
    double nagumo_alpha = 0.50;
    double wear_factor = 1.0;
};

class AdaptiveCbfEstimator {
public:
    explicit AdaptiveCbfEstimator(double forgetting_factor = 0.992);

    // Ingests plant sensor observations & control setpoints to recursively update parameter estimates
    void update_observation(double temp_c, double d_temp_dt,
                            double pressure_psi, double d_pressure_dt,
                            double vibration_rpm, double d_vibration_dt,
                            double heater_u, double pump_u, double valve_u,
                            double dt_sec = 0.1) noexcept;

    // Evaluates dynamic Nagumo barrier boundaries scaled by verified operational wear psi(wear)
    [[nodiscard]] AdaptiveNagumoLimits compute_adaptive_limits() const noexcept;

    [[nodiscard]] PlantParameterState snapshot() const noexcept;
    void reset() noexcept;

private:
    double lambda_ = 0.992;
    mutable std::mutex mu_;

    // Estimated parameter vector theta = [alpha_thermal, beta_pressure, gamma_friction]^T
    std::array<double, 3> theta_{0.15, 0.12, 1.25};
    // Covariance matrix diagonal elements P_ii
    std::array<double, 3> P_{100.0, 100.0, 100.0};

    // Golden baseline parameters for wear derivation
    static constexpr std::array<double, 3> kTheta0{0.15, 0.12, 1.25};

    uint64_t samples_ = 0;
};

} // namespace sentinel_agent