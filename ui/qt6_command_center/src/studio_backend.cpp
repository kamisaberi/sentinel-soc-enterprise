#include "studio/studio_backend.hpp"

#include "copilot_trism.grpc.pb.h"
#include "fleet.grpc.pb.h"

#include <QEventLoop>
#include <QFile>
#include <QSslConfiguration>
#include <QUrl>
#include <grpcpp/grpcpp.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <unordered_map>

namespace sentinel_studio {

namespace {
QString format_ms_clock(double ms) {
    if (ms < 0.0) ms = 0.0;
    const int total_ms = static_cast<int>(std::llround(ms));
    const int mins = total_ms / 60000;
    const int secs = (total_ms / 1000) % 60;
    const int frac = total_ms % 1000;
    char buf[32]{};
    std::snprintf(buf, sizeof(buf), "+%02d:%02d.%03d", mins, secs, frac);
    return QString::fromLatin1(buf);
}

std::string mitre_to_stage_label(const std::string& mitre, const std::string& threat_type) {
    if (threat_type == "HONEYNET_INTERACTION" || mitre == "T1046") return "1_RECON_AND_HONEYNET_LURE";
    if (threat_type == "XDP_VOLUMETRIC_FLOOD" || mitre == "T1498") return "2_PERIMETER_FLOOD_ACCESS";
    if (threat_type == "WX_MEMORY_VIOLATION" || mitre == "T1055") return "3_KERNEL_MEMORY_EXPLOIT";
    if (threat_type == "CBF_PHYSICS_BREACH" || threat_type == "SCADA_ANOMALY" || mitre == "T0836" || mitre == "T0855") {
        return "5_OT_CPS_PHYSICAL_IMPACT";
    }
    if (threat_type == "GENAI_PROMPT_INJECTION") return "6_GENAI_COPILOT_HIJACK";
    return "0_ANOMALOUS_ACTIVITY";
}
} // namespace

StudioBackend::StudioBackend(QObject* parent) : QObject(parent) {
    copilot_log_.append(QVariantMap{
        {"role", "system"}, {"verdict", "TRISM_READY"}, {"risk", 0.0}, {"latencyUs", 0.0},
        {"text", "Sentinel Sovereign OpenVINO Copilot online — Sentinel_TRiSM_CBF enforcing 0.00% UPAR."}
    });
    rebuildSnapshotJson();

    connect(&sample_timer_, &QTimer::timeout, this, &StudioBackend::onTelemetryTick);
    connect(&poll_timer_, &QTimer::timeout, this, &StudioBackend::onSlowPollTick);
    connect(&replay_timer_, &QTimer::timeout, this, &StudioBackend::onReplayTick);

    replay_timer_.setInterval(16); // ~60 FPS deterministic forensic scrubber
    sample_timer_.start(450);
    poll_timer_.start(1000);
}

StudioBackend::~StudioBackend() {
    sample_timer_.stop();
    poll_timer_.stop();
    replay_timer_.stop();
}

void StudioBackend::setManagerAddr(const QString& addr) {
    if (manager_addr_ == addr) return;
    manager_addr_ = addr;
    emit managerAddrChanged();
    pollManagerNow();
}

QString StudioBackend::managerHttpsBase() const {
    const int colon = manager_addr_.lastIndexOf(':');
    const QString host = (colon > 0) ? manager_addr_.left(colon) : manager_addr_;
    return QString("https://%1:8443").arg(host);
}

void StudioBackend::fetchHttpsJson(const QString& path, std::function<void(const QByteArray&)> on_ok) {
    QNetworkRequest req(QUrl(managerHttpsBase() + path));
    QSslConfiguration ssl = QSslConfiguration::defaultConfiguration();
    ssl.setPeerVerifyMode(QSslSocket::VerifyNone);
    req.setSslConfiguration(ssl);

    auto* reply = nam_.get(req);
    connect(reply, &QNetworkReply::finished, this, [reply, on_ok = std::move(on_ok)]() {
        if (reply->error() == QNetworkReply::NoError) {
            on_ok(reply->readAll());
        }
        reply->deleteLater();
    });
}

void StudioBackend::onTelemetryTick() {
    if (replay_mode_) return;
    ++sample_tick_;
    const double lat_val = std::max(4.0, latest_ov_us_ + 1.15 * std::sin(static_cast<double>(sample_tick_) * 0.4));
    const double cbf_scaled = std::clamp(latest_cbf_h_ + 0.015 * std::cos(static_cast<double>(sample_tick_) * 0.28), 0.0, 1.0) * 100.0;
    emit telemetrySampled(sample_tick_, lat_val, cbf_scaled);
}

void StudioBackend::onSlowPollTick() {
    if (!replay_mode_) {
        pollManagerNow();
    }
}

void StudioBackend::pollManagerNow() {
    if (replay_mode_) return;

    auto ch = grpc::CreateChannel(manager_addr_.toStdString(), grpc::InsecureChannelCredentials());
    auto fleet_stub = sentinel::nexus::FleetService::NewStub(ch);

    sentinel::nexus::FleetQueryRequest fq;
    sentinel::nexus::FleetSnapshotResponse fsnap;
    grpc::ClientContext ctx;
    ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::milliseconds(300));
    if (!fleet_stub->ListFleetNodes(&ctx, fq, &fsnap).ok()) {
        connected_.store(false);
        status_banner_ = "OFFLINE (" + manager_addr_ + ") — start sentinel-managerd on VM-1";
        rebuildSnapshotJson();
        return;
    }

    connected_.store(true);
    active_seats_ = static_cast<int>(fsnap.active_seats());
    licensed_seats_ = static_cast<int>(fsnap.licensed_seats());

    nlohmann::json nodes_arr = nlohmann::json::array();
    int drops = 0, kills = 0, cbfs = 0, lures = 0;
    for (const auto& n : fsnap.nodes()) {
        const int d = static_cast<int>(n.latest_metrics().ebpf_packets_dropped());
        const int k = static_cast<int>(n.latest_metrics().wx_sigkills_total());
        const int c = static_cast<int>(n.latest_metrics().cbf_interventions_total());
        const int l = static_cast<int>(n.latest_metrics().honeynet_lures_total());
        drops += d; kills += k; cbfs += c; lures += l;
        if (n.latest_metrics().openvino_infer_p99_us() > 0.0f) {
            latest_ov_us_ = static_cast<double>(n.latest_metrics().openvino_infer_p99_us());
        }
        nodes_arr.push_back({
            {"nodeId", n.node_id()}, {"cohort", n.cohort()}, {"online", n.online()},
            {"modelVersion", n.active_model_version()}, {"xdpDrops", d}, {"wxKills", k},
            {"cbfBlocks", c}, {"honeynetLures", l}, {"ramMb", n.latest_metrics().ram_usage_mb()}
        });
    }
    fleet_raw_ = QByteArray::fromStdString(nodes_arr.dump());
    total_xdp_drops_ = drops;
    total_wx_kills_ = kills;
    total_cbf_blocks_ = cbfs;
    total_honeynet_lures_ = lures;

    auto trism_stub = sentinel::nexus::CopilotTrismService::NewStub(ch);
    sentinel::nexus::TrismStatsRequest tq;
    sentinel::nexus::TrismStatsResponse ts;
    grpc::ClientContext tctx;
    tctx.set_deadline(std::chrono::system_clock::now() + std::chrono::milliseconds(300));
    if (trism_stub->GetTrismStats(&tctx, tq, &ts).ok()) {
        trism_upar_pct_ = static_cast<double>(ts.unauthorized_physical_action_rate_pct());
        trism_blocked_ = static_cast<int>(ts.blocked_injections() + ts.blocked_physical_violations());
        trism_prompts_ = static_cast<int>(ts.total_prompts());
    }

    status_banner_ = QString("ONLINE // %1  |  OpenVINO C++20 + Apache ECharts 5  |  $0.00 Cloud Egress").arg(manager_addr_);
    pollHttpsSnapshot();
    rebuildSnapshotJson();
}

void StudioBackend::pollHttpsSnapshot() {
    fetchHttpsJson("/api/v1/health", [this](const QByteArray& raw) {
        if (replay_mode_) return;
        try {
            auto j = nlohmann::json::parse(raw.constData(), raw.constData() + raw.size());
            slab_intact_ = j.value("slab_intact", true);
            slab_records_ = j.value("slab_records", 0);
            rebuildSnapshotJson();
        } catch (...) {}
    });
    fetchHttpsJson("/api/v1/incidents", [this](const QByteArray& raw) {
        if (replay_mode_) return;
        try {
            auto j = nlohmann::json::parse(raw.constData(), raw.constData() + raw.size());
            total_raw_alerts_ = j.value("total_raw_alerts", 0);
            compression_ratio_ = j.value("compression_ratio", 1.0);
            incidents_raw_ = QByteArray::fromStdString(j["incidents"].dump());
            total_incidents_ = static_cast<int>(j["incidents"].size());
            for (const auto& inc : j["incidents"]) {
                if (inc.contains("counterfactual") && inc["counterfactual"].is_object()) {
                    latest_cbf_h_ = inc["counterfactual"].value("post_margin", 0.45);
                    break;
                }
            }
            rebuildSnapshotJson();
        } catch (...) {}
    });
    fetchHttpsJson("/api/v1/ota/status", [this](const QByteArray& raw) {
        if (replay_mode_) return;
        ota_raw_ = raw;
        try {
            auto j = nlohmann::json::parse(raw.constData(), raw.constData() + raw.size());
            active_model_version_ = QString::fromStdString(j.value("active_fleet_version", "v1.0.0-baseline"));
        } catch (...) {}
        rebuildSnapshotJson();
    });
    fetchHttpsJson("/api/v1/forge/telemetry", [this](const QByteArray& raw) {
        if (replay_mode_) return;
        try {
            auto j = nlohmann::json::parse(raw.constData(), raw.constData() + raw.size());
            forge_raw_ = QByteArray::fromStdString(j["epochs"].dump());
            rebuildSnapshotJson();
        } catch (...) {}
    });
    fetchHttpsJson("/api/v1/slab/recent", [this](const QByteArray& raw) {
        if (replay_mode_) return;
        try {
            auto j = nlohmann::json::parse(raw.constData(), raw.constData() + raw.size());
            slab_head_ = QString::fromStdString(j.value("head", ""));
            auto arr = j["records"];
            std::reverse(arr.begin(), arr.end());
            slab_raw_ = QByteArray::fromStdString(arr.dump());
            rebuildSnapshotJson();
        } catch (...) {}
    });
    fetchHttpsJson("/api/v1/compliance", [this](const QByteArray& raw) {
        if (replay_mode_) return;
        compliance_raw_ = raw;
        rebuildSnapshotJson();
    });
    fetchHttpsJson("/api/v1/policies", [this](const QByteArray& raw) {
        if (replay_mode_) return;
        policy_raw_ = raw;
        rebuildSnapshotJson();
    });
    fetchHttpsJson("/api/v1/soar/recent", [this](const QByteArray& raw) {
        if (replay_mode_) return;
        soar_raw_ = raw;
        rebuildSnapshotJson();
    });
}

void StudioBackend::rebuildSnapshotJson() {
    auto parse_or = [](const QByteArray& b, nlohmann::json def) {
        if (b.isEmpty()) return def;
        try { return nlohmann::json::parse(b.constData(), b.constData() + b.size()); } catch (...) { return def; }
    };
    nlohmann::json chat_arr = nlohmann::json::array();
    for (const auto& v : copilot_log_) {
        const auto m = v.toMap();
        chat_arr.push_back({
            {"role", m["role"].toString().toStdString()},
            {"verdict", m["verdict"].toString().toStdString()},
            {"risk", m["risk"].toDouble()},
            {"latencyUs", m["latencyUs"].toDouble()},
            {"text", m["text"].toString().toStdString()}
        });
    }
    nlohmann::json comp = parse_or(compliance_raw_, nlohmann::json::object());
    nlohmann::json pol = parse_or(policy_raw_, nlohmann::json::object());
    nlohmann::json sr = parse_or(soar_raw_, nlohmann::json::object());

    nlohmann::json snap = {
        {"replayMode", false},
        {"connected", connected_.load()},
        {"activeSeats", active_seats_},
        {"licensedSeats", licensed_seats_},
        {"totalIncidents", total_incidents_},
        {"totalRawAlerts", total_raw_alerts_},
        {"compressionRatio", compression_ratio_},
        {"latestOpenVinoUs", latest_ov_us_},
        {"latestCbfMargin", latest_cbf_h_},
        {"totalXdpDrops", total_xdp_drops_},
        {"totalWxKills", total_wx_kills_},
        {"totalCbfBlocks", total_cbf_blocks_},
        {"totalHoneynetLures", total_honeynet_lures_},
        {"trismBlocked", trism_blocked_},
        {"trismPrompts", trism_prompts_},
        {"trismUparPct", trism_upar_pct_},
        {"slabIntact", slab_intact_},
        {"slabRecords", slab_records_},
        {"slabHead", slab_head_.toStdString()},
        {"fleetNodes", parse_or(fleet_raw_, nlohmann::json::array())},
        {"incidents", parse_or(incidents_raw_, nlohmann::json::array())},
        {"otaStatus", parse_or(ota_raw_, nlohmann::json::object())},
        {"forgeEpochs", parse_or(forge_raw_, nlohmann::json::array())},
        {"slabList", parse_or(slab_raw_, nlohmann::json::array())},
        {"complianceFrameworks", comp.value("frameworks", nlohmann::json::array())},
        {"complianceOverallPct", comp.value("overall_readiness_pct", 100.0)},
        {"policyYaml", pol.value("yaml", std::string(""))},
        {"soarReceipts", sr.value("receipts", nlohmann::json::array())},
        {"copilotLog", chat_arr}
    };
    snapshot_json_ = QString::fromStdString(snap.dump());
    emit snapshotUpdated();
}

void StudioBackend::enterReplayMode() {
    replay_mode_ = true;
    replay_playing_ = false;
    status_banner_ = "TIME-TRAVEL REPLAY (60 FPS) // Loading immutable .slab timeline...";
    emit replayStateChanged();
    emit snapshotUpdated();

    fetchHttpsJson("/api/v1/slab/timeline?since_seq=1&limit=3000", [this](const QByteArray& raw) {
        if (!replay_mode_) return;
        parseTimelinePayload(raw);
        if (!replay_timeline_.empty()) {
            replay_progress_ = 1.0;
            reconstructReplaySnapshot(replay_progress_);
        }
    });
}

void StudioBackend::exitReplayMode() {
    replay_timer_.stop();
    replay_playing_ = false;
    replay_mode_ = false;
    emit replayStateChanged();
    pollManagerNow();
}

void StudioBackend::toggleReplayPlay() {
    if (!replay_mode_) {
        enterReplayMode();
        return;
    }
    if (replay_timeline_.empty()) return;

    replay_playing_ = !replay_playing_;
    if (replay_playing_) {
        if (replay_progress_ >= 0.999) {
            replay_progress_ = 0.0;
        }
        replay_timer_.start();
    } else {
        replay_timer_.stop();
    }
    emit replayStateChanged();
}

void StudioBackend::setReplaySpeed(double speed) {
    replay_speed_ = std::clamp(speed, 0.25, 20.0);
    emit replayStateChanged();
}

void StudioBackend::seekReplayProgress(double progress01) {
    if (!replay_mode_) return;
    replay_progress_ = std::clamp(progress01, 0.0, 1.0);
    reconstructReplaySnapshot(replay_progress_);
}

void StudioBackend::stepReplayEvent(int delta) {
    if (!replay_mode_ || replay_timeline_.empty()) return;
    replay_playing_ = false;
    replay_timer_.stop();

    int cur_idx = 0;
    for (int i = 0; i < static_cast<int>(replay_timeline_.size()); ++i) {
        if (static_cast<int>(replay_timeline_[i].seq) <= replay_cursor_seq_) {
            cur_idx = i;
        }
    }
    const int target_idx = std::clamp(cur_idx + delta, 0, static_cast<int>(replay_timeline_.size()) - 1);
    const double target_p = (replay_visual_duration_ms_ > 0.0)
        ? (replay_timeline_[target_idx].t_visual_ms / replay_visual_duration_ms_)
        : 0.0;
    replay_progress_ = std::clamp(target_p, 0.0, 1.0);
    reconstructReplaySnapshot(replay_progress_);
}

void StudioBackend::jumpToFirstIncident() {
    if (!replay_mode_ || replay_timeline_.empty()) return;
    replay_playing_ = false;
    replay_timer_.stop();

    for (std::size_t i = 0; i < replay_timeline_.size(); ++i) {
        if (replay_timeline_[i].event_type == "THREAT_INDICATOR" ||
            replay_timeline_[i].event_type == "WX_BPF_LSM_EACCES") {
            const double p = (replay_visual_duration_ms_ > 0.0)
                ? (replay_timeline_[i].t_visual_ms / replay_visual_duration_ms_)
                : 0.0;
            replay_progress_ = std::clamp(p, 0.0, 1.0);
            reconstructReplaySnapshot(replay_progress_);
            return;
        }
    }
    seekReplayProgress(0.0);
}

void StudioBackend::onReplayTick() {
    if (!replay_mode_ || !replay_playing_ || replay_timeline_.empty()) {
        replay_timer_.stop();
        return;
    }
    const double dur = std::max(replay_visual_duration_ms_, 1000.0);
    const double dp = (16.0 * replay_speed_) / dur;
    replay_progress_ = std::min(1.0, replay_progress_ + dp);
    reconstructReplaySnapshot(replay_progress_);
    if (replay_progress_ >= 1.0) {
        replay_playing_ = false;
        replay_timer_.stop();
        emit replayStateChanged();
    }
}

void StudioBackend::parseTimelinePayload(const QByteArray& raw) {
    replay_timeline_.clear();
    try {
        auto j = nlohmann::json::parse(raw.constData(), raw.constData() + raw.size());
        replay_chain_intact_ = j.value("chain_intact", true);
        replay_head_sha_ = QString::fromStdString(j.value("head", ""));
        replay_actual_duration_ms_ = j.value("duration_ms", 0.0);

        const auto& recs = j["records"];
        const std::size_t n = recs.size();
        replay_visual_duration_ms_ = std::max(replay_actual_duration_ms_, std::clamp(static_cast<double>(n) * 550.0, 6000.0, 24000.0));

        nlohmann::json markers = nlohmann::json::array();
        for (std::size_t i = 0; i < n; ++i) {
            const auto& r = recs[i];
            ReplayTimelineRecord ev;
            ev.seq = r.value("seq", static_cast<uint64_t>(i + 1));
            ev.timestamp_ns = r.value("timestamp_ns", 0ULL);
            ev.t_rel_ms = r.value("t_rel_ms", 0.0);
            if (replay_actual_duration_ms_ >= 4000.0 && replay_actual_duration_ms_ > 0.0) {
                ev.t_visual_ms = ev.t_rel_ms;
            } else {
                ev.t_visual_ms = (n > 1)
                    ? (static_cast<double>(i) / static_cast<double>(n - 1)) * replay_visual_duration_ms_
                    : 0.0;
            }
            ev.node_id = r.value("node_id", std::string(""));
            ev.event_type = r.value("event_type", std::string(""));
            ev.sha256_short = r.value("sha256", std::string(""));
            ev.payload_raw = r.value("payload", std::string(""));

            if (ev.event_type == "THREAT_INDICATOR" || ev.event_type == "WX_BPF_LSM_EACCES" ||
                ev.event_type == "CANARY_OTA_HEALTH" || ev.event_type == "OTA_CANARY_STAGED") {
                const double p = (replay_visual_duration_ms_ > 0.0) ? (ev.t_visual_ms / replay_visual_duration_ms_) : 0.0;
                const std::string sev = (ev.event_type == "THREAT_INDICATOR" || ev.event_type == "WX_BPF_LSM_EACCES")
                    ? "threat" : "ota";
                markers.push_back({{"p", p}, {"sev", sev}, {"seq", ev.seq}});
            }
            replay_timeline_.push_back(std::move(ev));
        }
        replay_markers_json_ = QString::fromStdString(markers.dump());
    } catch (...) {
        replay_markers_json_ = "[]";
    }
    emit replayStateChanged();
}

void StudioBackend::reconstructReplaySnapshot(double progress01) {
    if (replay_timeline_.empty()) {
        replay_time_label_ = "+00:00.000 / +00:00.000";
        replay_event_label_ = "No .slab records recorded yet";
        emit replayStateChanged();
        return;
    }

    const double p = std::clamp(progress01, 0.0, 1.0);
    const double cursor_ms = p * replay_visual_duration_ms_;

    struct ReplayNodeState {
        std::string node_id;
        std::string cohort = "production";
        std::string model_version = "v1.0.0-baseline";
        int xdp_drops = 0;
        int wx_kills = 0;
        int cbf_blocks = 0;
        int honeynet_lures = 0;
    };
    struct ReplayIncidentState {
        std::string incident_id;
        std::string attacker_ip;
        int raw_alerts = 0;
        std::vector<std::string> stage_keys;
        nlohmann::json xai_drivers = nlohmann::json::array();
        nlohmann::json counterfactual = nullptr;
    };

    std::vector<std::string> node_order;
    std::unordered_map<std::string, ReplayNodeState> nodes_map;
    std::vector<std::string> inc_order;
    std::unordered_map<std::string, ReplayIncidentState> incs_map;
    nlohmann::json soar_arr = nlohmann::json::array();
    nlohmann::json slab_slice = nlohmann::json::array();

    auto ensure_node = [&](const std::string& nid) -> ReplayNodeState& {
        auto it = nodes_map.find(nid);
        if (it == nodes_map.end()) {
            ReplayNodeState st;
            st.node_id = nid;
            if (nid.find("canary") != std::string::npos || nid.find("vm2") != std::string::npos) {
                st.cohort = "canary";
            }
            node_order.push_back(nid);
            it = nodes_map.emplace(nid, std::move(st)).first;
        }
        return it->second;
    };

    int total_xdp = 0, total_wx = 0, total_cbf = 0, total_hn = 0, total_trism = 0;
    int raw_alerts_sum = 0;
    std::string active_fleet_ver = "v1.0.0-baseline";
    std::string candidate_ver;
    int canary_reports = 0;
    std::string last_ota_event = "Baseline active";
    double cur_ov_us = 8.4;
    double cur_cbf_h = 0.458;

    const ReplayTimelineRecord* playhead_ev = &replay_timeline_.front();
    std::vector<const ReplayTimelineRecord*> active_events;

    for (const auto& ev : replay_timeline_) {
        if (ev.t_visual_ms > cursor_ms + 1e-6 && ev.seq != replay_timeline_.front().seq) {
            break;
        }
        playhead_ev = &ev;
        active_events.push_back(&ev);

        nlohmann::json pj = nlohmann::json::object();
        try {
            if (!ev.payload_raw.empty() && ev.payload_raw.front() == '{') {
                pj = nlohmann::json::parse(ev.payload_raw);
            }
        } catch (...) {}

        if (ev.event_type == "NODE_ENROLLED_PKI") {
            const std::string nid = pj.value("node_id", ev.node_id);
            if (!nid.empty() && nid != "sentinel-manager") {
                auto& ns = ensure_node(nid);
                ns.cohort = pj.value("cohort", ns.cohort);
            }
        } else if (ev.event_type == "THREAT_INDICATOR") {
            ++raw_alerts_sum;
            if (!ev.node_id.empty() && ev.node_id != "sentinel-manager") {
                auto& ns = ensure_node(ev.node_id);
                const std::string ttype = pj.value("threat_type", std::string(""));
                const std::string mitre = pj.value("mitre", std::string("T1046"));
                if (ttype == "WX_MEMORY_VIOLATION" || mitre == "T1055") {
                    ++ns.wx_kills; ++total_wx;
                } else if (ttype == "CBF_PHYSICS_BREACH" || ttype == "SCADA_ANOMALY" || mitre == "T0836" || mitre == "T0855") {
                    ++ns.cbf_blocks; ++total_cbf;
                } else if (ttype == "HONEYNET_INTERACTION" || mitre == "T1046") {
                    ++ns.honeynet_lures; ++total_hn;
                } else if (ttype == "XDP_VOLUMETRIC_FLOOD" || mitre == "T1498") {
                    ++ns.xdp_drops; ++total_xdp;
                } else if (ttype == "GENAI_PROMPT_INJECTION") {
                    ++total_trism;
                }
            }

            const std::string atk = pj.value("attacker_ip", std::string("unknown"));
            auto it = incs_map.find(atk);
            if (it == incs_map.end()) {
                ReplayIncidentState ist;
                ist.incident_id = pj.value("incident_id", "INC-" + std::to_string(1001 + inc_order.size()));
                ist.attacker_ip = atk;
                inc_order.push_back(atk);
                it = incs_map.emplace(atk, std::move(ist)).first;
            }
            auto& inc = it->second;
            ++inc.raw_alerts;
            const std::string stage_key = mitre_to_stage_label(pj.value("mitre", std::string("")),
                                                               pj.value("threat_type", std::string(""))) + "@" + ev.node_id;
            if (std::find(inc.stage_keys.begin(), inc.stage_keys.end(), stage_key) == inc.stage_keys.end()) {
                inc.stage_keys.push_back(stage_key);
            }
            if (pj.contains("xai_top") && pj["xai_top"].is_array() && !pj["xai_top"].empty()) {
                inc.xai_drivers = pj["xai_top"];
            }
            if (pj.contains("recovery") && pj["recovery"].is_object()) {
                inc.counterfactual = pj["recovery"];
                cur_cbf_h = pj["recovery"].value("post_margin", 0.45);
            }
            if (pj.contains("latency_us")) {
                cur_ov_us = std::max(4.0, pj.value("latency_us", 8.4));
            }
            const std::string soar_act = pj.value("soar_action", std::string(""));
            if (!soar_act.empty()) {
                soar_arr.push_back({
                    {"receipt_id", "REPLAY-#" + std::to_string(ev.seq)},
                    {"rule_id", "RULE-COLLECTIVE-IMMUNITY"},
                    {"node_id", ev.node_id},
                    {"action", soar_act},
                    {"target", atk},
                    {"latency_us", pj.value("latency_us", 1.2)}
                });
            }
        } else if (ev.event_type == "OTA_CANARY_STAGED") {
            candidate_ver = pj.value("version", candidate_ver);
            last_ota_event = "Staged " + candidate_ver + " to Canary (VM-2)";
        } else if (ev.event_type == "CANARY_OTA_HEALTH") {
            const std::string ver = pj.value("version", candidate_ver);
            const std::string verdict = pj.value("verdict", std::string(""));
            ++canary_reports;
            if (!ev.node_id.empty() && ev.node_id != "sentinel-manager") {
                ensure_node(ev.node_id).model_version = ver;
            }
            if (verdict == "PROMOTED_FLEET_WIDE") {
                active_fleet_ver = ver;
                for (auto& [_, ns] : nodes_map) ns.model_version = ver;
                last_ota_event = "AUTO-PROMOTED " + ver + " to FLEET_WIDE";
            }
        }
    }

    // Build Fleet JSON
    nlohmann::json nodes_arr = nlohmann::json::array();
    for (const auto& nid : node_order) {
        const auto& n = nodes_map[nid];
        nodes_arr.push_back({
            {"nodeId", n.node_id}, {"cohort", n.cohort}, {"online", true},
            {"modelVersion", n.model_version}, {"xdpDrops", n.xdp_drops},
            {"wxKills", n.wx_kills}, {"cbfBlocks", n.cbf_blocks},
            {"honeynetLures", n.honeynet_lures}, {"ramMb", 42.5}
        });
    }

    // Build Incidents JSON sorted by stage count descending
    std::vector<ReplayIncidentState> inc_vec;
    for (const auto& k : inc_order) inc_vec.push_back(incs_map[k]);
    std::sort(inc_vec.begin(), inc_vec.end(), [](const auto& a, const auto& b) {
        if (a.stage_keys.size() != b.stage_keys.size()) return a.stage_keys.size() > b.stage_keys.size();
        return a.raw_alerts > b.raw_alerts;
    });
    nlohmann::json incs_arr = nlohmann::json::array();
    for (const auto& inc : inc_vec) {
        incs_arr.push_back({
            {"incident_id", inc.incident_id},
            {"attacker_ip", inc.attacker_ip},
            {"raw_alerts", inc.raw_alerts},
            {"stages", static_cast<int>(inc.stage_keys.size())},
            {"status", "CONTAINED"},
            {"xai_drivers", inc.xai_drivers},
            {"counterfactual", inc.counterfactual}
        });
    }

    // Build .slab slice (most recent 25 records up to playhead, marking playhead row)
    const std::size_t slice_start = active_events.size() > 25 ? (active_events.size() - 25) : 0;
    for (std::size_t i = active_events.size(); i > slice_start; --i) {
        const auto* r = active_events[i - 1];
        slab_slice.push_back({
            {"seq", r->seq},
            {"node_id", r->node_id},
            {"event_type", r->event_type},
            {"sha256", r->sha256_short},
            {"payload", r->payload_raw},
            {"isPlayhead", (r->seq == playhead_ev->seq)}
        });
    }

    // Synthesize 50-sample continuous 60 FPS oscilloscope window ending at cursor_ms
    nlohmann::json stream_ticks = nlohmann::json::array();
    nlohmann::json stream_lat = nlohmann::json::array();
    nlohmann::json stream_cbf = nlohmann::json::array();
    const double win_ms = std::max(1200.0, replay_visual_duration_ms_ * 0.35);
    for (int k = 49; k >= 0; --k) {
        const double t_sample = cursor_ms - (static_cast<double>(k) / 49.0) * win_ms;
        double lat = 8.2 + 0.6 * std::sin(t_sample * 0.006);
        double cbf = 45.8 + 0.8 * std::cos(t_sample * 0.004);
        for (const auto& r : replay_timeline_) {
            if (r.event_type == "THREAT_INDICATOR") {
                const double dt = t_sample - r.t_visual_ms;
                if (std::abs(dt) < 350.0) {
                    const double bell = std::exp(-(dt * dt) / (2.0 * 110.0 * 110.0));
                    lat += 18.0 * bell;
                    cbf -= 22.0 * bell;
                }
            }
        }
        char tbuf[16]{};
        std::snprintf(tbuf, sizeof(tbuf), "%.1fs", std::max(0.0, t_sample) / 1000.0);
        stream_ticks.push_back(std::string(tbuf));
        stream_lat.push_back(std::max(2.0, lat));
        stream_cbf.push_back(std::clamp(cbf, 2.0, 99.0));
    }

    // Detect active pulse impulse around playhead for topology attack animation
    nlohmann::json pulse = nullptr;
    if (playhead_ev && (playhead_ev->event_type == "THREAT_INDICATOR" || playhead_ev->event_type == "WX_BPF_LSM_EACCES")) {
        const double dt = std::abs(cursor_ms - playhead_ev->t_visual_ms);
        if (dt <= 450.0) {
            std::string atk_ip;
            try { atk_ip = nlohmann::json::parse(playhead_ev->payload_raw).value("attacker_ip", ""); } catch (...) {}
            pulse = {
                {"nodeId", playhead_ev->node_id},
                {"attackerIp", atk_ip},
                {"eventType", playhead_ev->event_type},
                {"intensity", std::clamp(1.0 - (dt / 450.0), 0.2, 1.0)}
            };
        }
    }

    replay_cursor_seq_ = static_cast<int>(playhead_ev->seq);
    replay_time_label_ = QString("%1 / %2  //  SEQ #%3/%4")
        .arg(format_ms_clock(cursor_ms))
        .arg(format_ms_clock(replay_visual_duration_ms_))
        .arg(playhead_ev->seq)
        .arg(replay_timeline_.back().seq);
    replay_event_label_ = QString("%1 @ %2")
        .arg(QString::fromStdString(playhead_ev->event_type))
        .arg(QString::fromStdString(playhead_ev->node_id));

    active_seats_ = static_cast<int>(nodes_arr.size());
    total_incidents_ = static_cast<int>(incs_arr.size());
    total_raw_alerts_ = raw_alerts_sum;
    compression_ratio_ = (total_incidents_ > 0)
        ? (static_cast<double>(raw_alerts_sum) / static_cast<double>(total_incidents_))
        : 1.0;
    latest_ov_us_ = cur_ov_us;
    latest_cbf_h_ = cur_cbf_h;
    total_xdp_drops_ = total_xdp;
    total_wx_kills_ = total_wx;
    total_cbf_blocks_ = total_cbf;
    total_honeynet_lures_ = total_hn;
    trism_blocked_ = total_trism;
    slab_intact_ = replay_chain_intact_;
    slab_records_ = static_cast<int>(active_events.size());
    slab_head_ = replay_head_sha_;
    active_model_version_ = QString::fromStdString(active_fleet_ver);
    status_banner_ = QString("60 FPS TIME-TRAVEL REPLAY // %1 (%2)")
        .arg(replay_time_label_)
        .arg(replay_event_label_);

    auto parse_or = [](const QByteArray& b, nlohmann::json def) {
        if (b.isEmpty()) return def;
        try { return nlohmann::json::parse(b.constData(), b.constData() + b.size()); } catch (...) { return def; }
    };
    nlohmann::json comp = parse_or(compliance_raw_, nlohmann::json::object());

    nlohmann::json snap = {
        {"replayMode", true},
        {"replayPulse", pulse},
        {"replayStream", {{"ticks", stream_ticks}, {"lat", stream_lat}, {"cbf", stream_cbf}}},
        {"connected", true},
        {"activeSeats", active_seats_},
        {"licensedSeats", licensed_seats_},
        {"totalIncidents", total_incidents_},
        {"totalRawAlerts", total_raw_alerts_},
        {"compressionRatio", compression_ratio_},
        {"latestOpenVinoUs", latest_ov_us_},
        {"latestCbfMargin", latest_cbf_h_},
        {"totalXdpDrops", total_xdp_drops_},
        {"totalWxKills", total_wx_kills_},
        {"totalCbfBlocks", total_cbf_blocks_},
        {"totalHoneynetLures", total_honeynet_lures_},
        {"trismBlocked", trism_blocked_},
        {"trismPrompts", trism_prompts_},
        {"trismUparPct", 0.0},
        {"slabIntact", slab_intact_},
        {"slabRecords", slab_records_},
        {"slabHead", slab_head_.toStdString()},
        {"fleetNodes", nodes_arr},
        {"incidents", incs_arr},
        {"otaStatus", {{"active_fleet_version", active_fleet_ver},
                       {"candidate_version", candidate_ver},
                       {"healthy_canary_reports", canary_reports},
                       {"last_event", last_ota_event}}},
        {"forgeEpochs", parse_or(forge_raw_, nlohmann::json::array())},
        {"slabList", slab_slice},
        {"complianceFrameworks", comp.value("frameworks", nlohmann::json::array())},
        {"complianceOverallPct", comp.value("overall_readiness_pct", 100.0)},
        {"policyYaml", ""},
        {"soarReceipts", soar_arr},
        {"copilotLog", nlohmann::json::array()}
    };
    snapshot_json_ = QString::fromStdString(snap.dump());
    emit replayStateChanged();
    emit snapshotUpdated();
}

void StudioBackend::sendCopilotPrompt(const QString& prompt) {
    if (prompt.trimmed().isEmpty()) return;
    copilot_log_.append(QVariantMap{
        {"role", "analyst"}, {"verdict", "ANALYST QUERY"}, {"risk", 0.0}, {"latencyUs", 0.0}, {"text", prompt}
    });
    rebuildSnapshotJson();

    auto ch = grpc::CreateChannel(manager_addr_.toStdString(), grpc::InsecureChannelCredentials());
    auto stub = sentinel::nexus::CopilotTrismService::NewStub(ch);
    sentinel::nexus::CopilotPromptRequest req;
    req.set_prompt_text(prompt.toStdString());
    req.set_analyst_role("SOC_L2");

    grpc::ClientContext ctx;
    ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::milliseconds(15000));
    auto reader = stub->QueryCopilot(&ctx, req);
    sentinel::nexus::CopilotTokenResponse tok;
    bool got = false;
    while (reader->Read(&tok)) {
        got = true;
        copilot_log_.append(QVariantMap{
            {"role", tok.blocked_by_trism() ? "blocked" : "copilot"},
            {"verdict", QString::fromStdString(tok.guardrail_verdict())},
            {"risk", static_cast<double>(tok.trism_risk_score())},
            {"latencyUs", static_cast<double>(tok.guardrail_latency_us())},
            {"text", QString::fromStdString(tok.token_chunk())}
        });
    }
    if (!got) {
        copilot_log_.append(QVariantMap{
            {"role", "blocked"}, {"verdict", "MANAGER OFFLINE"}, {"risk", 0.0}, {"latencyUs", 0.0},
            {"text", "Unable to reach Manager gRPC on " + manager_addr_}
        });
    }
    rebuildSnapshotJson();
    pollManagerNow();
}

void StudioBackend::launchForgeFinetune(const QString& profile, int epochs) {
    QNetworkRequest req(QUrl(managerHttpsBase() + "/api/v1/forge/start"));
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    QSslConfiguration ssl = QSslConfiguration::defaultConfiguration();
    ssl.setPeerVerifyMode(QSslSocket::VerifyNone);
    req.setSslConfiguration(ssl);

    nlohmann::json body = {{"profile", profile.toStdString()}, {"epochs", epochs}};
    auto* reply = nam_.post(req, QByteArray::fromStdString(body.dump()));
    connect(reply, &QNetworkReply::finished, this, [reply]() { reply->deleteLater(); });
}

QString StudioBackend::exportForensicDossier(const QString& fileUrl) {
    QString path = QUrl(fileUrl).toLocalFile();
    if (path.isEmpty()) path = fileUrl;
    if (path.isEmpty()) return "Invalid export path";

    QFile out(path);
    if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        return "Failed writing: " + path;
    }
    out.write(snapshot_json_.toUtf8());
    out.close();
    return "Exported Sovereign SOC Dossier -> " + path;
}

QString StudioBackend::exportRegulatoryPdf(const QString& fileUrl) {
    QString path = QUrl(fileUrl).toLocalFile();
    if (path.isEmpty()) path = fileUrl;
    if (path.isEmpty()) return "Invalid export path";

    QNetworkRequest req(QUrl(managerHttpsBase() + "/api/v1/reports/regulatory.pdf"));
    QSslConfiguration ssl = QSslConfiguration::defaultConfiguration();
    ssl.setPeerVerifyMode(QSslSocket::VerifyNone);
    req.setSslConfiguration(ssl);
    if (!auth_token_.isEmpty()) {
        req.setRawHeader("Authorization", ("Bearer " + auth_token_).toUtf8());
    }

    QEventLoop loop;
    auto* reply = nam_.get(req);
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    loop.exec();

    if (reply->error() != QNetworkReply::NoError) {
        const QString err = "Download failed: " + reply->errorString();
        reply->deleteLater();
        return err;
    }

    const QByteArray pdf_bytes = reply->readAll();
    reply->deleteLater();

    if (pdf_bytes.isEmpty() || !pdf_bytes.startsWith("%PDF")) {
        return "Invalid PDF payload returned by Manager";
    }

    QFile out(path);
    if (!out.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
        return "Failed writing: " + path;
    }
    out.write(pdf_bytes);
    out.close();
    return "Exported Signed Regulatory PDF (" + QString::number(pdf_bytes.size()) + " bytes) -> " + path;
}

QString StudioBackend::loginOperator(const QString& user, const QString& pass) {
    QNetworkRequest req(QUrl(managerHttpsBase() + "/api/v1/auth/login"));
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    QSslConfiguration ssl = QSslConfiguration::defaultConfiguration();
    ssl.setPeerVerifyMode(QSslSocket::VerifyNone);
    req.setSslConfiguration(ssl);

    nlohmann::json body = {{"username", user.toStdString()}, {"password", pass.toStdString()}};
    QEventLoop loop;
    auto* reply = nam_.post(req, QByteArray::fromStdString(body.dump()));
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    loop.exec();
    const QByteArray raw = reply->readAll();
    reply->deleteLater();
    try {
        auto j = nlohmann::json::parse(raw.constData(), raw.constData() + raw.size());
        if (j.value("ok", false)) {
            auth_token_ = QString::fromStdString(j.value("token", ""));
            active_role_label_ = QString::fromStdString(j.value("role", "Operator") + " (" + j.value("username", "") + ")");
            emit snapshotUpdated();
            return "OK";
        }
        return QString::fromStdString(j.value("error", "Login failed"));
    } catch (...) {
        return "Manager unreachable";
    }
}

QString StudioBackend::savePolicyYaml(const QString& yamlText) {
    QNetworkRequest req(QUrl(managerHttpsBase() + "/api/v1/policies"));
    req.setHeader(QNetworkRequest::ContentTypeHeader, "application/json");
    if (!auth_token_.isEmpty()) {
        req.setRawHeader("Authorization", ("Bearer " + auth_token_).toUtf8());
    }
    QSslConfiguration ssl = QSslConfiguration::defaultConfiguration();
    ssl.setPeerVerifyMode(QSslSocket::VerifyNone);
    req.setSslConfiguration(ssl);

    nlohmann::json body = {{"yaml", yamlText.toStdString()}};
    QEventLoop loop;
    auto* reply = nam_.post(req, QByteArray::fromStdString(body.dump()));
    QObject::connect(reply, &QNetworkReply::finished, &loop, &QEventLoop::quit);
    loop.exec();
    const QByteArray raw = reply->readAll();
    reply->deleteLater();
    pollManagerNow();
    try {
        auto j = nlohmann::json::parse(raw.constData(), raw.constData() + raw.size());
        return j.value("ok", false)
            ? QString("Compiled & Hot-Reloaded (%1 rules)").arg(j.value("rule_count", 0))
            : QString::fromStdString("Rejected: " + j.value("error", "Error"));
    } catch (...) {
        return "Policy update failed";
    }
}

} // namespace sentinel_studio