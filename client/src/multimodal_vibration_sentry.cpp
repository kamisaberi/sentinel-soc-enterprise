#include "agent/multimodal_vibration_sentry.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <complex>
#include <cstring>

namespace sentinel_agent {

namespace {
constexpr std::size_t kN = ShmAcousticVibrationFrame::kWindowSize;
constexpr std::size_t kModes = 16;
constexpr double kPi = 3.14159265358979323846;

void fft_radix2_64(std::array<std::complex<double>, kN>& buf, bool inverse) noexcept {
    // Bit-reversal permutation for N = 64 (6 bits)
    for (std::size_t i = 0; i < kN; ++i) {
        std::size_t rev = 0;
        for (int b = 0; b < 6; ++b) {
            if ((i >> b) & 1U) rev |= (1ULL << (5 - b));
        }
        if (i < rev) std::swap(buf[i], buf[rev]);
    }

    const double sign = inverse ? 1.0 : -1.0;
    for (std::size_t len = 2; len <= kN; len <<= 1) {
        const double ang = sign * (2.0 * kPi / static_cast<double>(len));
        const std::complex<double> wlen(std::cos(ang), std::sin(ang));
        for (std::size_t i = 0; i < kN; i += len) {
            std::complex<double> w(1.0, 0.0);
            const std::size_t half = len >> 1;
            for (std::size_t j = 0; j < half; ++j) {
                const auto u = buf[i + j];
                const auto v = buf[i + j + half] * w;
                buf[i + j] = u + v;
                buf[i + j + half] = u - v;
                w *= wlen;
            }
        }
    }

    if (inverse) {
        const double inv_n = 1.0 / static_cast<double>(kN);
        for (auto& x : buf) x *= inv_n;
    }
}

inline double gelu_approx(double x) noexcept {
    constexpr double kSqrt2OverPi = 0.7978845608028654;
    const double inner = kSqrt2OverPi * (x + 0.044715 * x * x * x);
    return 0.5 * x * (1.0 + std::tanh(inner));
}
} // namespace

VibrationFnoVerdict MultimodalVibrationSentry::analyze_window(
    const ShmAcousticVibrationFrame& frame) noexcept {
    const auto t0 = std::chrono::steady_clock::now();
    VibrationFnoVerdict out;

    if (frame.magic != ShmAcousticVibrationFrame::MAGIC_VIB1 ||
        !std::isfinite(frame.sample_rate_hz) || frame.sample_rate_hz <= 0.0f ||
        !std::isfinite(frame.shaft_rpm)) {
        out.safe = false;
        out.anomaly_score = 1.0;
        out.fault_class = "INVALID_SHM_VIBRATION_FRAME";
        out.latency_us = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count();
        return out;
    }

    std::array<std::complex<double>, kN> fa{};
    std::array<std::complex<double>, kN> fs{};
    double sum_a2 = 0.0;
    double sum_s2 = 0.0;

    for (std::size_t i = 0; i < kN; ++i) {
        const double a = static_cast<double>(frame.accel_window[i]);
        const double s = static_cast<double>(frame.acoustic_window[i]);
        if (!std::isfinite(a) || !std::isfinite(s)) {
            out.safe = false;
            out.anomaly_score = 1.0;
            out.fault_class = "NON_FINITE_SENSOR_IEEE754";
            out.latency_us = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count();
            return out;
        }
        sum_a2 += a * a;
        sum_s2 += s * s;
        const double hann = 0.5 * (1.0 - std::cos(2.0 * kPi * static_cast<double>(i) / static_cast<double>(kN - 1)));
        fa[i] = std::complex<double>(a * hann, 0.0);
        fs[i] = std::complex<double>(s * hann, 0.0);
    }

    out.accel_rms_g = std::sqrt(sum_a2 / static_cast<double>(kN));
    out.acoustic_rms = std::sqrt(sum_s2 / static_cast<double>(kN));

    // Forward 64-point FFT on accelerometer & acoustic channels
    fft_radix2_64(fa, false);
    fft_radix2_64(fs, false);

    // Compute spectral band metrics (Nyquist bins 1..31)
    double low_a = 0.0, high_a = 0.0;
    double low_s = 0.0, high_s = 0.0;
    double log_sum_s = 0.0;
    std::complex<double> cross_hi(0.0, 0.0);

    for (std::size_t k = 1; k < kN / 2; ++k) {
        const double pa = std::norm(fa[k]);
        const double ps = std::norm(fs[k]);
        if (k <= 5) {
            low_a += pa;
            low_s += ps;
        } else {
            high_a += pa;
            high_s += ps;
            log_sum_s += std::log(ps + 1e-12);
            cross_hi += fa[k] * std::conj(fs[k]);
        }
    }

    const double hf_ratio_a = high_a / (low_a + high_a + 1e-9);
    const double hf_ratio_s = high_s / (low_s + high_s + 1e-9);
    out.high_freq_ratio = 0.5 * (hf_ratio_a + hf_ratio_s);

    const double arith_mean_hi = high_s / 26.0 + 1e-12;
    const double geom_mean_hi = std::exp(log_sum_s / 26.0);
    out.spectral_flatness = std::clamp(geom_mean_hi / arith_mean_hi, 0.0, 1.0);
    out.cross_modal_coherence = std::clamp(
        std::abs(cross_hi) / (std::sqrt(high_a * high_s) + 1e-9), 0.0, 1.0);

    // 1D Spectral Fourier Neural Operator (FNO) block on retained modes k = 0..15 + high-band modes
    std::array<std::complex<double>, kN> fno_spec{};
    for (std::size_t k = 1; k < kN / 2; ++k) {
        // Spectral kernel weights: attenuate nominal 1X shaft bins, amplify defect/cavitation harmonics
        const double band_gain = (k <= 5) ? 0.12 : ((k < kModes) ? 1.35 : 1.15);
        const std::complex<double> w_aa(band_gain, 0.08 * static_cast<double>(k % 3));
        const std::complex<double> w_as(0.65 * band_gain, -0.05);
        const auto yk = w_aa * fa[k] + w_as * fs[k];
        fno_spec[k] = yk;
        fno_spec[kN - k] = std::conj(yk);
    }

    fft_radix2_64(fno_spec, true);

    double fno_energy_acc = 0.0;
    for (std::size_t i = 0; i < kN; ++i) {
        const double bypass = 0.08 * static_cast<double>(frame.accel_window[i]) +
                              0.06 * static_cast<double>(frame.acoustic_window[i]);
        const double act = gelu_approx(fno_spec[i].real() + bypass);
        fno_energy_acc += act * act;
    }
    out.fno_spectral_energy = std::sqrt(fno_energy_acc / static_cast<double>(kN));

    // SCADA temporal correlation (physical vibration anomaly within <= 250 ms of SCADA write command)
    if (frame.associated_scada_fc != 0 &&
        frame.timestamp_ns >= frame.scada_timestamp_ns &&
        (frame.timestamp_ns - frame.scada_timestamp_ns) <= 250000000ULL) {
        out.scada_correlated = true;
    }

    const double imbalance_score = std::clamp((out.accel_rms_g - 0.55) / 0.75, 0.0, 1.0);
    const double bearing_cav_score = std::clamp(
        0.40 * hf_ratio_a +
        0.30 * hf_ratio_s +
        0.25 * std::clamp(out.fno_spectral_energy / 0.65, 0.0, 1.0) +
        0.15 * std::clamp((out.acoustic_rms - 0.15) / 0.35, 0.0, 1.0),
        0.0, 1.0);

    out.anomaly_score = std::max(imbalance_score, bearing_cav_score);
    out.safe = (out.anomaly_score < 0.65);

    if (out.safe) {
        out.fault_class = "HEALTHY_NOMINAL";
    } else if (bearing_cav_score >= imbalance_score) {
        out.fault_class = (out.spectral_flatness >= 0.22) ? "PUMP_CAVITATION_SURGE" : "BEARING_RACE_DEFECT";
    } else {
        out.fault_class = "ROTOR_IMBALANCE";
    }

    out.latency_us = std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count();
    return out;
}

VibrationFnoVerdict MultimodalVibrationSentry::analyze_shm_bytes(
    std::span<const uint8_t> shm_payload) noexcept {
    if (shm_payload.size() < sizeof(ShmAcousticVibrationFrame)) {
        VibrationFnoVerdict v;
        v.safe = false;
        v.anomaly_score = 1.0;
        v.fault_class = "TRUNCATED_SHM_VIBRATION_FRAME";
        return v;
    }
    ShmAcousticVibrationFrame frame{};
    std::memcpy(&frame, shm_payload.data(), sizeof(ShmAcousticVibrationFrame));
    return analyze_window(frame);
}

} // namespace sentinel_agent