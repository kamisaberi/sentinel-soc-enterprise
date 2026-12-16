#include "manager/manager_server.hpp"

#include <atomic>
#include <chrono>
#include <csignal>
#include <iostream>
#include <string>
#include <thread>

namespace {
volatile std::sig_atomic_t g_stop_requested = 0;
void on_sig(int) {
    g_stop_requested = 1;
}
} // namespace

int main(int argc, char** argv) {
    std::string cfg_path = "/home/kami/sentinel-soc-enterprise/manager/configs/manager_vm1.yaml";
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string(argv[i]) == "--config") cfg_path = argv[i + 1];
    }

    try {
        auto cfg = sentinel_manager::ManagerServer::load_config(cfg_path);
        sentinel_manager::ManagerServer server(std::move(cfg));
        std::signal(SIGINT, on_sig);
        std::signal(SIGTERM, on_sig);
        server.start_async();

        // Poll async-signal-safe flag outside signal context to avoid gRPC absl::Mutex deadlock
        while (!g_stop_requested) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        server.stop();
    } catch (const std::exception& e) {
        std::cerr << "[FATAL] sentinel-managerd: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
