#include "agent/wx_edr_monitor.hpp"

#include <csignal>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace sentinel_agent {

namespace {
std::string read_proc_comm(pid_t pid) {
    std::ifstream ifs("/proc/" + std::to_string(pid) + "/comm");
    std::string name;
    if (ifs) std::getline(ifs, name);
    return name;
}
} // namespace

std::vector<WxViolationEvent> WxEdrMonitor::inspect_pid(pid_t pid, bool enforce_sigkill) const {
    std::vector<WxViolationEvent> hits;
    const auto t0 = std::chrono::steady_clock::now();

    std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
    if (!maps) return hits;

    const std::string comm = read_proc_comm(pid);
    std::string line;
    while (std::getline(maps, line)) {
        std::istringstream iss(line);
        std::string addr_range, perms;
        iss >> addr_range >> perms;
        if (perms == "rwxp") {
            WxViolationEvent ev;
            ev.pid = pid;
            ev.process_name = comm;
            ev.rwx_region = addr_range;
            if (enforce_sigkill && pid > 1) {
                ev.sigkill_dispatched = (::kill(pid, SIGKILL) == 0);
            }
            const auto t1 = std::chrono::steady_clock::now();
            ev.mitigation_latency_us = std::chrono::duration<double, std::micro>(t1 - t0).count();
            hits.push_back(std::move(ev));
            break; // Process terminated synchronously on first W^X violation
        }
    }
    return hits;
}

std::vector<WxViolationEvent> WxEdrMonitor::scan_watched_processes(
    const std::vector<std::string>& name_prefixes,
    bool enforce_sigkill) const {
    std::vector<WxViolationEvent> all_hits;
    namespace fs = std::filesystem;
    std::error_code ec;
    for (const auto& entry : fs::directory_iterator("/proc", ec)) {
        if (!entry.is_directory()) continue;
        const std::string fname = entry.path().filename().string();
        if (fname.empty() || !std::isdigit(static_cast<unsigned char>(fname[0]))) continue;
        pid_t pid = 0;
        try {
            pid = static_cast<pid_t>(std::stoi(fname));
        } catch (...) {
            continue;
        }
        const std::string comm = read_proc_comm(pid);
        bool matched = false;
        for (const auto& pref : name_prefixes) {
            if (comm.rfind(pref, 0) == 0) {
                matched = true;
                break;
            }
        }
        if (matched) {
            auto sub = inspect_pid(pid, enforce_sigkill);
            all_hits.insert(all_hits.end(), sub.begin(), sub.end());
        }
    }
    return all_hits;
}

} // namespace sentinel_agent
