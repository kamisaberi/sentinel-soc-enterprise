#include "soc_common/openvino_session.hpp"

#include <chrono>
#include <cstring>
#include <filesystem>
#include <stdexcept>

namespace soc_common {

OpenVinoSession::OpenVinoSession(std::string device)
    : device_(std::move(device)) {}

std::shared_ptr<OpenVinoSession::CompiledState> OpenVinoSession::compile_internal(
    const std::string& model_path,
    const std::string& version_tag) {
    namespace fs = std::filesystem;
    std::shared_ptr<ov::Model> ov_model;
    std::string resolved_path = model_path;

    try {
        ov_model = core_.read_model(model_path);
    } catch (const std::exception& primary_err) {
        // If OpenVINO Python 2026 IR opset exceeds Ubuntu system C++ SDK 2024.0.0, seamlessly load sibling ONNX opset-13 into native OpenVINO
        fs::path candidate(model_path);
        if (candidate.extension() == ".xml") {
            fs::path sibling_onnx = candidate;
            sibling_onnx.replace_extension(".onnx");
            if (fs::exists(sibling_onnx)) {
                ov_model = core_.read_model(sibling_onnx.string());
                resolved_path = sibling_onnx.string();
            } else {
                throw std::runtime_error(std::string("OpenVINO read_model failed (") + primary_err.what() +
                                         ") and no sibling .onnx fallback exists at " + sibling_onnx.string());
            }
        } else {
            throw;
        }
    }

    auto compiled = core_.compile_model(ov_model, device_,
        ov::hint::performance_mode(ov::hint::PerformanceMode::LATENCY),
        ov::inference_num_threads(1));

    auto st = std::make_shared<CompiledState>();
    st->compiled_model = std::move(compiled);
    st->input_elements = ov::shape_size(ov_model->input().get_shape());
    st->output_elements = ov::shape_size(ov_model->output().get_shape());
    st->version_tag = version_tag;
    st->artifact_path = resolved_path;
    return st;
}

void OpenVinoSession::load_model(const std::string& model_path, const std::string& version_tag) {
    auto next_state = compile_internal(model_path, version_tag);
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    state_ = std::move(next_state);
}

void OpenVinoSession::hot_swap_model(const std::string& new_model_path, const std::string& new_version_tag) {
    // Compile off the hot path before acquiring exclusive lock for sub-microsecond pointer swap
    auto next_state = compile_internal(new_model_path, new_version_tag);
    std::unique_lock<std::shared_mutex> lock(state_mu_);
    state_ = std::move(next_state);
}

InferenceResult OpenVinoSession::infer(const std::vector<float>& input) const {
    std::shared_ptr<CompiledState> local_state;
    {
        std::shared_lock<std::shared_mutex> lock(state_mu_);
        local_state = state_;
    }
    if (!local_state) {
        throw std::runtime_error("OpenVinoSession::infer called before load_model");
    }
    if (input.size() != local_state->input_elements) {
        throw std::invalid_argument("Input size mismatch: got " + std::to_string(input.size()) +
                                    ", expected " + std::to_string(local_state->input_elements));
    }

    auto t0 = std::chrono::steady_clock::now();
    ov::InferRequest req = local_state->compiled_model.create_infer_request();
    ov::Tensor in_tensor = req.get_input_tensor(0);
    std::memcpy(in_tensor.data<float>(), input.data(), input.size() * sizeof(float));
    req.infer();
    ov::Tensor out_tensor = req.get_output_tensor(0);
    const float* out_ptr = out_tensor.data<const float>();

    InferenceResult res;
    res.output.assign(out_ptr, out_ptr + local_state->output_elements);
    auto t1 = std::chrono::steady_clock::now();
    res.latency_us = std::chrono::duration<double, std::micro>(t1 - t0).count();
    res.active_version = local_state->version_tag;
    infer_counter_.fetch_add(1, std::memory_order_relaxed);
    return res;
}

std::size_t OpenVinoSession::input_size() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    return state_ ? state_->input_elements : 0;
}

std::size_t OpenVinoSession::output_size() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    return state_ ? state_->output_elements : 0;
}

std::string OpenVinoSession::active_version() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    return state_ ? state_->version_tag : "unloaded";
}

std::string OpenVinoSession::loaded_artifact_path() const {
    std::shared_lock<std::shared_mutex> lock(state_mu_);
    return state_ ? state_->artifact_path : "";
}

uint64_t OpenVinoSession::total_inferences() const {
    return infer_counter_.load(std::memory_order_relaxed);
}

} // namespace soc_common
