#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <string>

namespace sentinel_agent {

struct ShmAcousticVibrationFrame {
    static constexpr uint32_t MAGIC_VIB1 = 0x56494231U; // "VIB1"
    static constexpr std::size_t kWindowSize = 64;

    uint32_t magic = MAGIC_VIB1;
    uint32_t sensor_id = 1;
    uint32_t frame_seq = 0;
    float sample_rate_hz = 12800.0f;
    float shaft_rpm = 1200.0f;
    uint64_t timestamp_ns = 0;
    uint64_t scada_timestamp_ns = 0;
    uint8_t associated_scada_fc = 0;
    uint8_t reserved[7]{};
    std::array<float, kWindowSize> accel_window{};
    std::array<float, kWindowSize> acoustic_window{};
};

struct VibrationFnoVerdict {
    bool safe = true;
    double anomaly_score = 0.0;
    double fno_spectral_energy = 0.0;
    double high_freq_ratio = 0.0;
    double spectral_flatness = 0.0;
    double cross_modal_coherence = 0.0;
    double accel_rms_g = 0.0;
    double acoustic_rms = 0.0;
    bool scada_correlated = false;
    double latency_us = 0.0;
    std::string fault_class = "HEALTHY_NOMINAL";
};

class MultimodalVibrationSentry {
public:
    // Zero-heap-allocation 64-point 1D Spectral Fourier Neural Operator (FNO)
    [[nodiscard]] static VibrationFnoVerdict analyze_window(
        const ShmAcousticVibrationFrame& frame) noexcept;

    [[nodiscard]] static VibrationFnoVerdict analyze_shm_bytes(
        std::span<const uint8_t> shm_payload) noexcept;
};

} // namespace sentinel_agent