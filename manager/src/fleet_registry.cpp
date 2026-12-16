#include "manager/fleet_registry.hpp"

#include <chrono>

namespace sentinel_manager {

namespace {
uint64_t now_ns_sys() {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count());
}
} // namespace

FleetRegistry::FleetRegistry(uint32_t licensed_seats)
    : licensed_seats_(licensed_seats),
      signing_kp_(soc_common::CryptoUtils::generate_ed25519_keypair()) {}

bool FleetRegistry::register_node(const sentinel::nexus::RegistrationRequest& req,
                                  std::string& out_node_id,
                                  std::string& out_msg) {
    std::lock_guard<std::mutex> lock(mu_);
    std::string nid = req.identity().hostname();
    if (nid.empty()) nid = req.identity().machine_uuid();
    if (nid.empty()) nid = "node-" + std::to_string(nodes_.size() + 1);

    if (nodes_.find(nid) == nodes_.end() && nodes_.size() >= licensed_seats_) {
        out_msg = "Commercial license seat limit reached (" + std::to_string(licensed_seats_) + ")";
        return false;
    }

    ManagedNode node;
    node.node_id = nid;
    node.identity = req.identity();
    node.cohort = req.canary_cohort().empty() ? "production" : req.canary_cohort();
    node.last_seen_ns = now_ns_sys();
    node.online = true;
    nodes_[nid] = std::move(node);
    out_node_id = nid;
    out_msg = "Enrolled into Sovereign SOC fleet (cohort=" + nodes_[nid].cohort + ")";
    return true;
}

bool FleetRegistry::record_heartbeat(const sentinel::nexus::HeartbeatRequest& req) {
    std::lock_guard<std::mutex> lock(mu_);
    auto& node = nodes_[req.node_id()];
    if (node.node_id.empty()) {
        node.node_id = req.node_id();
        node.cohort = (req.node_id().find("canary") != std::string::npos || req.node_id().find("vm2") != std::string::npos)
            ? "canary" : "production";
    }
    node.last_seen_ns = req.timestamp_ns() > 0 ? req.timestamp_ns() : now_ns_sys();
    node.online = true;
    node.latest_metrics = req.metrics();
    if (!req.active_model_version().empty()) node.active_model_version = req.active_model_version();
    if (!req.slab_head_sha256().empty()) node.slab_head_sha256 = req.slab_head_sha256();
    node.sensors.assign(req.sensors().begin(), req.sensors().end());
    return true;
}

bool FleetRegistry::deregister_node(const std::string& node_id) {
    std::lock_guard<std::mutex> lock(mu_);
    return nodes_.erase(node_id) > 0;
}

std::vector<ManagedNode> FleetRegistry::snapshot(uint64_t now_ns, uint64_t stale_after_ns) const {
    std::lock_guard<std::mutex> lock(mu_);
    std::vector<ManagedNode> out;
    out.reserve(nodes_.size());
    for (const auto& [_, n] : nodes_) {
        ManagedNode copy = n;
        copy.online = (now_ns >= copy.last_seen_ns) ? ((now_ns - copy.last_seen_ns) <= stale_after_ns) : true;
        out.push_back(std::move(copy));
    }
    return out;
}

uint32_t FleetRegistry::active_seats() const {
    std::lock_guard<std::mutex> lock(mu_);
    return static_cast<uint32_t>(nodes_.size());
}

} // namespace sentinel_manager
