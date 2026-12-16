#pragma once

#include <atomic>
#include <cstdint>
#include <memory>
#include <shared_mutex>
#include <string>
#include <vector>

#include <openvino/openvino.hpp>

namespace soc_common {

struct InferenceResult {
    std::vector<float> output;
    double latency_us = 0.0;
    std::string active_version;
};

class OpenVinoSession {
public:
    explicit OpenVinoSession(std::string device = "CPU");

    // Loads OpenVINO IR (.xml/.bin) with automatic native OpenVINO fallback to sibling .onnx if IR opset exceeds SDK
    void load_model(const std::string& model_path, const std::string& version_tag = "v1.0.0");

    // Thread-safe atomic live hot-swap (for zero-downtime Canary/Fleet OTA deployment)
    void hot_swap_model(const std::string& new_model_path, const std::string& new_version_tag);

    // Executes synchronous C++ OpenVINO inference with nanosecond timing
    [[nodiscard]] InferenceResult infer(const std::vector<float>& input) const;

    [[nodiscard]] std::size_t input_size() const;
    [[nodiscard]] std::size_t output_size() const;
    [[nodiscard]] std::string active_version() const;
    [[nodiscard]] std::string loaded_artifact_path() const;
    [[nodiscard]] uint64_t total_inferences() const;

private:
    struct CompiledState {
        ov::CompiledModel compiled_model;
        std::size_t input_elements = 0;
        std::size_t output_elements = 0;
        std::string version_tag;
        std::string artifact_path;
    };

    std::shared_ptr<CompiledState> compile_internal(const std::string& model_path,
                                                    const std::string& version_tag);

    std::string device_;
    ov::Core core_;
    mutable std::shared_mutex state_mu_;
    std::shared_ptr<CompiledState> state_;
    mutable std::atomic<uint64_t> infer_counter_{0};
};

} // namespace soc_common
