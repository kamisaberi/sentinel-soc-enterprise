#include "agent/syscall_provenance_mgr.hpp"

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>

namespace sentinel_agent {

namespace {
struct KernelProvEvent {
    uint64_t timestamp_ns;
    uint32_t pid;
    uint32_t ppid;
    uint32_t uid;
    uint32_t op_type;
    char comm[16];
    char target[64];
    uint32_t extra_val;
};

std::string op_to_label(uint32_t op) {
    switch (op) {
        case 1: return "execve";
        case 2: return "connect";
        case 3: return "openat";
        default: return "syscall";
    }
}
} // namespace

SyscallProvenanceMgr::~SyscallProvenanceMgr() {
    detach_ebpf_provenance();
}

int SyscallProvenanceMgr::handle_ringbuf_event(void* ctx, void* data, std::size_t size) {
    if (!ctx || !data || size < sizeof(KernelProvEvent)) return 0;
    auto* self = static_cast<SyscallProvenanceMgr*>(ctx);
    const auto* kev = static_cast<const KernelProvEvent*>(data);

    SyscallProvRecord rec;
    rec.timestamp_ns = kev->timestamp_ns;
    rec.pid = static_cast<pid_t>(kev->pid);
    rec.ppid = static_cast<pid_t>(kev->ppid);
    rec.uid = kev->uid;
    rec.op_type = kev->op_type;
    rec.comm = std::string(kev->comm, ::strnlen(kev->comm, sizeof(kev->comm)));
    rec.target = std::string(kev->target, ::strnlen(kev->target, sizeof(kev->target)));
    rec.extra_val = kev->extra_val;

    self->record_event_userspace(std::move(rec));
    return 0;
}

pid_t SyscallProvenanceMgr::probe_proc_ppid(pid_t pid) {
    std::ifstream stat("/proc/" + std::to_string(pid) + "/stat");
    if (!stat) return 0;
    std::string s;
    std::vector<std::string> parts;
    while (stat >> s) parts.push_back(s);
    if (parts.size() >= 4) {
        try { return static_cast<pid_t>(std::stoi(parts[3])); } catch (...) {}
    }
    return 0;
}

std::string SyscallProvenanceMgr::probe_proc_comm(pid_t pid) {
    std::ifstream ifs("/proc/" + std::to_string(pid) + "/comm");
    std::string comm;
    if (ifs) std::getline(ifs, comm);
    return comm.empty() ? ("pid:" + std::to_string(pid)) : comm;
}

bool SyscallProvenanceMgr::attach_ebpf_provenance(const std::string& bpf_obj_path) {
    std::lock_guard<std::mutex> lock(mu_);
    if (bpf_obj_) return ebpf_active_.load(std::memory_order_acquire);

    if (!std::filesystem::exists(bpf_obj_path)) return false;

    bpf_obj_ = bpf_object__open_file(bpf_obj_path.c_str(), nullptr);
    if (!bpf_obj_) return false;

    if (bpf_object__load(bpf_obj_) != 0) {
        bpf_object__close(bpf_obj_);
        bpf_obj_ = nullptr;
        return false;
    }

    bpf_program* tp_exec = bpf_object__find_program_by_name(bpf_obj_, "tracepoint__syscalls__sys_enter_execve");
    bpf_program* tp_conn = bpf_object__find_program_by_name(bpf_obj_, "tracepoint__syscalls__sys_enter_connect");
    bpf_program* tp_open = bpf_object__find_program_by_name(bpf_obj_, "tracepoint__syscalls__sys_enter_openat");
    bpf_map* pol_map = bpf_object__find_map_by_name(bpf_obj_, "prov_policy_map");
    bpf_map* rb_map = bpf_object__find_map_by_name(bpf_obj_, "prov_ringbuf");

    if (!tp_exec || !tp_conn || !tp_open || !pol_map || !rb_map) {
        bpf_object__close(bpf_obj_);
        bpf_obj_ = nullptr;
        return false;
    }

    policy_map_fd_ = bpf_map__fd(pol_map);
    const uint32_t zero = 0;
    struct { uint32_t agent_pid; uint32_t res; } pol{static_cast<uint32_t>(::getpid()), 0};
    (void)bpf_map_update_elem(policy_map_fd_, &zero, &pol, BPF_ANY);

    ringbuf_ = ring_buffer__new(bpf_map__fd(rb_map), &SyscallProvenanceMgr::handle_ringbuf_event, this, nullptr);
    if (!ringbuf_) {
        bpf_object__close(bpf_obj_);
        bpf_obj_ = nullptr;
        policy_map_fd_ = -1;
        return false;
    }

    link_execve_ = bpf_program__attach(tp_exec);
    link_connect_ = bpf_program__attach(tp_conn);
    link_openat_ = bpf_program__attach(tp_open);
    if (!link_execve_ || !link_connect_ || !link_openat_) {
        if (link_execve_) { bpf_link__destroy(link_execve_); link_execve_ = nullptr; }
        if (link_connect_) { bpf_link__destroy(link_connect_); link_connect_ = nullptr; }
        if (link_openat_) { bpf_link__destroy(link_openat_); link_openat_ = nullptr; }
        ring_buffer__free(ringbuf_);
        ringbuf_ = nullptr;
        bpf_object__close(bpf_obj_);
        bpf_obj_ = nullptr;
        policy_map_fd_ = -1;
        return false;
    }

    ebpf_active_.store(true, std::memory_order_release);
    return true;
}

void SyscallProvenanceMgr::detach_ebpf_provenance() {
    ebpf_active_.store(false, std::memory_order_release);
    std::lock_guard<std::mutex> lock(mu_);
    if (link_execve_) { bpf_link__destroy(link_execve_); link_execve_ = nullptr; }
    if (link_connect_) { bpf_link__destroy(link_connect_); link_connect_ = nullptr; }
    if (link_openat_) { bpf_link__destroy(link_openat_); link_openat_ = nullptr; }
    if (ringbuf_) { ring_buffer__free(ringbuf_); ringbuf_ = nullptr; }
    if (bpf_obj_) { bpf_object__close(bpf_obj_); bpf_obj_ = nullptr; }
    policy_map_fd_ = -1;
}

void SyscallProvenanceMgr::poll_ringbuf(int timeout_ms) {
    if (!ebpf_active_.load(std::memory_order_acquire)) return;
    std::lock_guard<std::mutex> lock(mu_);
    if (ringbuf_) {
        (void)ring_buffer__poll(ringbuf_, timeout_ms);
    }
}

void SyscallProvenanceMgr::record_event_userspace(SyscallProvRecord rec) {
    std::lock_guard<std::mutex> lock(mu_);
    history_.push_back(std::move(rec));
    while (history_.size() > kMaxHistory) {
        history_.pop_front();
    }
}

std::size_t SyscallProvenanceMgr::ring_size() const {
    std::lock_guard<std::mutex> lock(mu_);
    return history_.size();
}

CausalAncestryDag SyscallProvenanceMgr::backtrack_causal_dag(
    pid_t trigger_pid,
    const std::string& trigger_label,
    const std::string& fallback_attacker_ip) const {
    std::lock_guard<std::mutex> lock(mu_);

    CausalAncestryDag dag;
    dag.trigger_pid = trigger_pid;
    dag.trigger_label = trigger_label;

    std::vector<pid_t> pid_chain;
    pid_t cur = trigger_pid;
    for (int depth = 0; depth < 12 && cur > 1; ++depth) {
        pid_chain.push_back(cur);
        pid_t p = 0;
        for (auto it = history_.rbegin(); it != history_.rend(); ++it) {
            if (it->pid == cur && it->ppid > 0) {
                p = it->ppid;
                break;
            }
        }
        if (p == 0) p = probe_proc_ppid(cur);
        if (p <= 1 || p == cur) break;
        cur = p;
    }
    if (pid_chain.empty()) pid_chain.push_back(trigger_pid);

    std::vector<CausalProvenanceNode> raw_nodes;
    for (pid_t p : pid_chain) {
        bool had_event = false;
        for (const auto& ev : history_) {
            if (ev.pid == p) {
                had_event = true;
                std::string det = ev.target;
                if (ev.op_type == 2 && ev.extra_val > 0) {
                    det += ":" + std::to_string(ev.extra_val);
                }
                raw_nodes.push_back(CausalProvenanceNode{
                    ev.pid, ev.ppid, ev.comm, op_to_label(ev.op_type), det, ev.timestamp_ns
                });
            }
        }
        if (!had_event && std::filesystem::exists("/proc/" + std::to_string(p))) {
            raw_nodes.push_back(CausalProvenanceNode{
                p, probe_proc_ppid(p), probe_proc_comm(p), "process_alive", "/proc/" + std::to_string(p), 0
            });
        }
    }

    std::sort(raw_nodes.begin(), raw_nodes.end(), [](const auto& a, const auto& b) {
        if (a.timestamp_ns != b.timestamp_ns) {
            return a.timestamp_ns < b.timestamp_ns;
        }
        return a.pid < b.pid;
    });

    dag.nodes = std::move(raw_nodes);

    std::ostringstream path_oss;
    for (std::size_t i = 0; i < dag.nodes.size(); ++i) {
        const auto& n = dag.nodes[i];
        path_oss << n.comm << "[" << n.pid << "](" << n.action << ":" << (n.detail.empty() ? "-" : n.detail) << ")";
        if (i + 1 < dag.nodes.size()) path_oss << " -> ";
    }
    path_oss << " -> [TRIGGER:" << trigger_label << "]";
    dag.ancestry_path_str = path_oss.str();

    std::string root_proc = "unknown";
    std::string root_det;
    for (const auto& n : dag.nodes) {
        if (n.action != "process_alive" && n.comm.rfind("pid:", 0) != 0) {
            root_proc = n.comm;
            root_det = n.detail;
            break;
        }
    }
    if (root_proc == "unknown" && !dag.nodes.empty()) {
        root_proc = dag.nodes.front().comm;
        root_det = dag.nodes.front().detail;
    } else if (root_proc == "unknown") {
        root_proc = probe_proc_comm(trigger_pid);
    }

    dag.root_cause_summary = "Causal Root: " + root_proc +
                             (root_det.empty() ? "" : (" [" + root_det + "]")) +
                             (fallback_attacker_ip.empty() ? "" : (" <- Ingress " + fallback_attacker_ip));
    return dag;
}

} // namespace sentinel_agent