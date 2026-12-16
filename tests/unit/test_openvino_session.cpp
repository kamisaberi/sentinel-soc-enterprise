#include "soc_common/openvino_session.hpp"

#include <algorithm>
#include <atomic>
#include <cassert>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <numeric>
#include <thread>
#include <vector>

int main() {
    const std::filesystem::path reg = "/home/kami/sentinel-soc-enterprise/models/ir_registry";
    const std::vector<std::pair<std::string, std::size_t>> models = {
        {"anomaly_bvae_ov/model.xml", 32},
        {"neural_shapley_xai_ov/model.xml", 32},
        {"counterfactual_cbf_ov/model.xml", 8},
        {"trism_guardrail_ov/model.xml", 32}
    };

    for (const auto& [rel_path, dim] : models) {
        const auto full = reg / rel_path;
        assert(std::filesystem::exists(full));

        soc_common::OpenVinoSession session("CPU");
        session.load_model(full.string(), "v1.0.0-baseline");
        assert(session.input_size() == dim);

        std::vector<float> vec(dim, 0.25f);
        // Warmup
        for (int i = 0; i < 50; ++i) {
            auto r = session.infer(vec);
            assert(!r.output.empty());
        }

        std::vector<double> lats;
        lats.reserve(500);
        for (int i = 0; i < 500; ++i) {
            auto r = session.infer(vec);
            lats.push_back(r.latency_us);
        }
        std::sort(lats.begin(), lats.end());
        const double mean = std::accumulate(lats.begin(), lats.end(), 0.0) / static_cast<double>(lats.size());
        const double p99 = lats[static_cast<std::size_t>(lats.size() * 0.99)];

        std::cout << "[PASS] OpenVINO C++ [" << rel_path << "] artifact=" << session.loaded_artifact_path()
                  << " | mean=" << std::fixed << std::setprecision(2) << mean
                  << " us | p99=" << p99 << " us\n";
    }

    // Verify concurrent atomic live model hot-swap (Canary OTA simulation)
    soc_common::OpenVinoSession swap_sess("CPU");
    const auto mpath = (reg / "anomaly_bvae_ov/model.xml").string();
    swap_sess.load_model(mpath, "v1.0.0");

    std::atomic<bool> running{true};
    std::atomic<bool> saw_v2{false};
    std::thread reader([&]() {
        std::vector<float> x(32, 0.1f);
        while (running.load(std::memory_order_relaxed)) {
            auto r = swap_sess.infer(x);
            if (r.active_version == "v2.0.0-canary") {
                saw_v2.store(true, std::memory_order_relaxed);
            }
        }
    });

    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    swap_sess.hot_swap_model(mpath, "v2.0.0-canary");
    std::this_thread::sleep_for(std::chrono::milliseconds(30));
    running.store(false, std::memory_order_relaxed);
    reader.join();

    assert(saw_v2.load());
    assert(swap_sess.active_version() == "v2.0.0-canary");
    std::cout << "[PASS] test_openvino_session: All 4 models + concurrent atomic hot-swap verified.\n";
    return 0;
}
