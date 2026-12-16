#include "manager/manager_server.hpp"

#include <csignal>
#include <iostream>
#include <string>

namespace {
sentinel_manager::ManagerServer* g_mgr = nullptr;
void on_sig(int) {
    if (g_mgr) g_mgr->stop();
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
        g_mgr = &server;
        std::signal(SIGINT, on_sig);
        std::signal(SIGTERM, on_sig);
        server.start_async();
        server.wait();
    } catch (const std::exception& e) {
        std::cerr << "[FATAL] sentinel-managerd: " << e.what() << "\n";
        return 1;
    }
    return 0;
}
