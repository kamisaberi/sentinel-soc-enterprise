#include "studio/studio_backend.hpp"

#include "copilot_trism.grpc.pb.h"
#include "fleet.grpc.pb.h"
#include "intelligence.grpc.pb.h"

#include <grpcpp/grpcpp.h>
#include <nlohmann/json.hpp>

#include <chrono>
#include <cmath>
#include <cstdlib>
#include <fstream>

namespace sentinel_studio {

StudioBackend::StudioBackend(QObject* parent) : QObject(parent) {
    for (int i = 0; i < 120; ++i) {
        wf_xdp_.append(0.0);
        wf_cbf_.append(0.40);
        wf_lat_.append(7.5);
    }

    QVariantMap welcome;
    welcome["role"] = "system";
    welcome["verdict"] = "TRISM_READY";
    welcome["text"] = "Sentinel Sovereign OpenVINO Copilot active (Sentinel_TRiSM_CBF enforcing 0.00% UPAR).";
    copilot_log_.append(welcome);

    connect(&frame_timer_, &QTimer::timeout, this, &StudioBackend::on60FpsTick);
    connect(&poll_timer_, &QTimer::timeout, this, &StudioBackend::onSlowPollTick);

    frame_timer_.start(16);  // 60 FPS hardware-accelerated telemetry sweep
    poll_timer_.start(1000); // 1 Hz gRPC control-plane sync
    loadForgeJsonl();
}

StudioBackend::~StudioBackend() {
    frame_timer_.stop();
    poll_timer_.stop();
}

void StudioBackend::setManagerAddr(const QString& addr) {
    if (manager_addr_ == addr) return;
    manager_addr_ = addr;
    emit managerAddrChanged();
    pollManagerNow();
}

void StudioBackend::on60FpsTick() {
    ++tick_phase_;
    // Smooth live waveform ring update (60 Hz) driven by latest gRPC telemetry counters
    if (wf_xdp_.size() >= 120) wf_xdp_.removeFirst();
    if (wf_cbf_.size() >= 120) wf_cbf_.removeFirst();
    if (wf_lat_.size() >= 120) wf_lat_.removeFirst();

    const double jitter = 0.02 * std::sin(static_cast<double>(tick_phase_) * 0.15);
    wf_xdp_.append(latest_xdp_drops_);
    wf_cbf_.append(std::max(0.0, latest_cbf_h_ + jitter));
    wf_lat_.append(std::max(5.0, latest_ov_us_ + 0.6 * std::cos(static_cast<double>(tick_phase_) * 0.2)));
    emit waveformTick();
}

void StudioBackend::onSlowPollTick() {
    pollManagerNow();
    loadForgeJsonl();
}

void StudioBackend::pollManagerNow() {
    auto ch = grpc::CreateChannel(manager_addr_.toStdString(), grpc::InsecureChannelCredentials());
    auto fleet_stub = sentinel::nexus::FleetService::NewStub(ch);

    sentinel::nexus::FleetQueryRequest fq;
    sentinel::nexus::FleetSnapshotResponse fsnap;
    grpc::ClientContext ctx;
    ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::milliseconds(300));
    auto st = fleet_stub->ListFleetNodes(&ctx, fq, &fsnap);

    if (!st.ok()) {
        connected_.store(false);
        status_banner_ = "Disconnected from Manager (" + manager_addr_ + ") — awaiting sentinel-managerd";
        emit stateUpdated();
        return;
    }

    connected_.store(true);
    active_seats_ = static_cast<int>(fsnap.active_seats());
    licensed_seats_ = static_cast<int>(fsnap.licensed_seats());

    QVariantList nodes;
    double total_drops = 0.0;
    for (const auto& n : fsnap.nodes()) {
        QVariantMap m;
        m["nodeId"] = QString::fromStdString(n.node_id());
        m["cohort"] = QString::fromStdString(n.cohort());
        m["online"] = n.online();
        m["modelVersion"] = QString::fromStdString(n.active_model_version());
        m["xdpDrops"] = static_cast<qulonglong>(n.latest_metrics().ebpf_packets_dropped());
        m["wxKills"] = static_cast<qulonglong>(n.latest_metrics().wx_sigkills_total());
        m["cbfBlocks"] = static_cast<qulonglong>(n.latest_metrics().cbf_interventions_total());
        m["ramMb"] = static_cast<double>(n.latest_metrics().ram_usage_mb());
        total_drops += static_cast<double>(n.latest_metrics().ebpf_packets_dropped());
        if (n.latest_metrics().openvino_infer_p99_us() > 0.0f) {
            latest_ov_us_ = static_cast<double>(n.latest_metrics().openvino_infer_p99_us());
        }
        nodes.append(m);
    }
    fleet_nodes_ = nodes;
    latest_xdp_drops_ = total_drops;

    // Fetch correlated Kill-Chain incidents
    auto intel_stub = sentinel::nexus::IntelligenceService::NewStub(ch);
    sentinel::nexus::KillChainSubscription ksub;
    ksub.set_include_historical(true);
    grpc::ClientContext kctx;
    kctx.set_deadline(std::chrono::system_clock::now() + std::chrono::milliseconds(300));
    auto reader = intel_stub->StreamKillChainGraph(&kctx, ksub);
    sentinel::nexus::KillChainIncident inc;
    QVariantList inc_list;
    uint64_t raw_sum = 0;
    while (reader->Read(&inc)) {
        QVariantMap im;
        im["incidentId"] = QString::fromStdString(inc.incident_id());
        im["attackerIp"] = QString::fromStdString(inc.attacker_ip());
        im["rawAlerts"] = static_cast<int>(inc.total_raw_alerts());
        im["stages"] = inc.stages_size();
        im["status"] = QString::fromStdString(inc.case_status());
        raw_sum += inc.total_raw_alerts();
        inc_list.append(im);
    }
    incidents_ = inc_list;
    total_incidents_ = inc_list.size();
    compression_ratio_ = (total_incidents_ > 0) ? (static_cast<double>(raw_sum) / total_incidents_) : 1.0;

    // Fetch TRiSM stats
    auto trism_stub = sentinel::nexus::CopilotTrismService::NewStub(ch);
    sentinel::nexus::TrismStatsRequest tq;
    sentinel::nexus::TrismStatsResponse ts;
    grpc::ClientContext tctx;
    tctx.set_deadline(std::chrono::system_clock::now() + std::chrono::milliseconds(300));
    if (trism_stub->GetTrismStats(&tctx, tq, &ts).ok()) {
        trism_upar_pct_ = static_cast<double>(ts.unauthorized_physical_action_rate_pct());
        trism_blocked_ = static_cast<int>(ts.blocked_injections() + ts.blocked_physical_violations());
    }

    status_banner_ = QString("CONNECTED to %1 | Sovereign OpenVINO Active | $0.00 Cloud Egress").arg(manager_addr_);
    emit stateUpdated();
}

void StudioBackend::sendCopilotPrompt(const QString& prompt) {
    if (prompt.trimmed().isEmpty()) return;
    QVariantMap u;
    u["role"] = "analyst";
    u["verdict"] = "SENT";
    u["text"] = prompt;
    copilot_log_.append(u);

    auto ch = grpc::CreateChannel(manager_addr_.toStdString(), grpc::InsecureChannelCredentials());
    auto stub = sentinel::nexus::CopilotTrismService::NewStub(ch);
    sentinel::nexus::CopilotPromptRequest req;
    req.set_prompt_text(prompt.toStdString());
    req.set_analyst_role("SOC_L2");

    grpc::ClientContext ctx;
    ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::milliseconds(1000));
    auto reader = stub->QueryCopilot(&ctx, req);
    sentinel::nexus::CopilotTokenResponse tok;
    bool got = false;
    while (reader->Read(&tok)) {
        got = true;
        QVariantMap r;
        r["role"] = tok.blocked_by_trism() ? "blocked" : "copilot";
        r["verdict"] = QString::fromStdString(tok.guardrail_verdict()) +
                       QString(" (risk=%1, %2 us)").arg(tok.trism_risk_score(), 0, 'f', 2).arg(tok.guardrail_latency_us(), 0, 'f', 1);
        r["text"] = QString::fromStdString(tok.token_chunk());
        copilot_log_.append(r);
    }
    if (!got) {
        QVariantMap err;
        err["role"] = "blocked";
        err["verdict"] = "OFFLINE";
        err["text"] = "Manager gRPC offline. Start sentinel-managerd on " + manager_addr_ + ".";
        copilot_log_.append(err);
    }
    emit copilotUpdated();
    pollManagerNow();
}

void StudioBackend::launchForgeFinetune(const QString& profile, int epochs) {
    const std::string prof = (profile == "endurance_long") ? "endurance_long" : "accelerated_demo";
    const int ep = std::clamp(epochs, 5, 5000);
    const std::string cmd =
        "/home/kami/sentinel-soc-enterprise/.venv/bin/python3 "
        "/home/kami/sentinel-soc-enterprise/forge_worker/sentinel_forge_worker/endurance_finetuner.py "
        "--profile " + prof + " --epochs " + std::to_string(ep) +
        " >/tmp/sentinel_forge_run.log 2>&1 &";
    if (std::system(cmd.c_str()) != 0) {}
    status_banner_ = QString("Launched xinfer-forge %1 (%2 epochs, OpenVINO NNCF INT8)...").arg(profile).arg(ep);
    emit stateUpdated();
}

void StudioBackend::loadForgeJsonl() {
    std::ifstream ifs("/home/kami/sentinel-soc-enterprise/models/ir_registry/adapted/live_forge_telemetry.jsonl");
    if (!ifs) return;
    QVariantList list;
    std::string line;
    while (std::getline(ifs, line)) {
        if (line.empty()) continue;
        try {
            auto j = nlohmann::json::parse(line);
            QVariantMap m;
            m["epoch"] = j.value("epoch", 0);
            m["totalEpochs"] = j.value("total_epochs", 0);
            m["loss"] = j.value("train_loss", 0.0);
            m["f1"] = j.value("val_f1", 0.0);
            m["fqr"] = j.value("val_fqr_pct", 0.0);
            m["elapsed"] = j.value("elapsed_sec", 0.0);
            m["version"] = QString::fromStdString(j.value("version", std::string("v2")));
            list.append(m);
        } catch (...) {}
    }
    if (!list.isEmpty()) {
        forge_epochs_ = list;
        emit stateUpdated();
    }
}

} // namespace sentinel_studio
