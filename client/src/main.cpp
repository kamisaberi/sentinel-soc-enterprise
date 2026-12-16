#include "agent/agent_daemon.hpp"

#include <chrono>
#include <csignal>
#include <iostream>
#include <string>
#include <thread>

namespace {
volatile std::sig_atomic_t g_stop_requested = 0;
void handle_signal(int) {
    g_stop_requested = 1;
}
} // namespace

int main(int argc, char** argv) {
    std::string config_path = "/home/kami/sentinel-soc-enterprise/client/configs/agent_vm2_it_canary.yaml";
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string(argv[i]) == "--config") config_path = argv[i + 1];
    }

    try {
        auto cfg = sentinel_agent::AgentDaemon::load_config(config_path);
        sentinel_agent::AgentDaemon daemon(std::move(cfg));
        std::signal(SIGINT, handle_signal);
        std::signal(SIGTERM, handle_signal);

        std::thread worker([&daemon]() { daemon.start(); });
        while (!g_stop_requested) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
        daemon.stop();
        if (worker.joinable()) worker.join();
    } catch (const std::exception& e) {
        std::cerr << "[FATAL] sentinel-agentd: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
