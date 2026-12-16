#include "agent/agent_daemon.hpp"

#include <csignal>
#include <iostream>
#include <string>

namespace {
sentinel_agent::AgentDaemon* g_agent = nullptr;
void handle_signal(int) {
    if (g_agent) g_agent->stop();
}
} // namespace

int main(int argc, char** argv) {
    std::string config_path = "/home/kami/sentinel-soc-enterprise/client/configs/agent_vm2_it_canary.yaml";
    for (int i = 1; i + 1 < argc; ++i) {
        if (std::string(argv[i]) == "--config") {
            config_path = argv[i + 1];
        }
    }

    try {
        auto cfg = sentinel_agent::AgentDaemon::load_config(config_path);
        sentinel_agent::AgentDaemon daemon(std::move(cfg));
        g_agent = &daemon;
        std::signal(SIGINT, handle_signal);
        std::signal(SIGTERM, handle_signal);
        daemon.start();
    } catch (const std::exception& e) {
        std::cerr << "[FATAL] sentinel-agentd: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
