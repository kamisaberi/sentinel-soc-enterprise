#pragma once

#include <sys/types.h>
#include <cstdint>
#include <string>
#include <vector>

namespace sentinel_agent {

struct WxViolationEvent {
    pid_t pid = 0;
    std::string process_name;
    std::string rwx_region;
    bool sigkill_dispatched = false;
    double mitigation_latency_us = 0.0;
};

class WxEdrMonitor {
public:
    // Inspects /proc/<pid>/maps for unauthorized anonymous rwxp memory and synchronously SIGKILLs if enforce=true
    [[nodiscard]] std::vector<WxViolationEvent> inspect_pid(pid_t pid, bool enforce_sigkill = true) const;

    // Scans all watched process names (e.g., "sentinel-vm2-it", "wx_probe") across /proc
    [[nodiscard]] std::vector<WxViolationEvent> scan_watched_processes(
        const std::vector<std::string>& name_prefixes,
        bool enforce_sigkill = true) const;
};

} // namespace sentinel_agent
