#include "studio/studio_backend.hpp"

#include "copilot_trism.grpc.pb.h"
#include "fleet.grpc.pb.h"

#include <QSslConfiguration>
#include <QUrl>
#include <grpcpp/grpcpp.h>
#include <nlohmann/json.hpp>

#include <algorithm>
#include <chrono>
#include <cmath>

namespace sentinel_studio {

StudioBackend::StudioBackend(QObject* parent) : QObject(parent) {
    for (int i = 0; i < 120; ++i) {
        wf_xdp_.append(0.0);
        wf_cbf_.append(0.45);
        wf_lat_.append(8.0);
    }

    ota_status_["slot"] = "anomaly_bvae";
    ota_status_["active_fleet_version"] = "v1.0.0-baseline";
    ota_status_["candidate_version"] = "";
    ota_status_["stage"] = 3;
    ota_status_["healthy_canary_reports"] = 0;
    ota_status_["rolled_back"] = false;
    ota_status_["last_event"] = "Baseline OpenVINO FP32 active";

    QVariantMap welcome;
    welcome["role"] = "system";
    welcome["verdict"] = "TRISM_READY";
    welcome["risk"] = 0.0;
    welcome["latencyUs"] = 0.0;
    welcome["text"] = "Sentinel Sovereign OpenVINO Copilot online — Sentinel_TRiSM_CBF enforcing 0.00% UPAR.";
    copilot_log_.append(welcome);

    connect(&frame_timer_, &QTimer::timeout, this, &StudioBackend::on60FpsTick);
    connect(&poll_timer_, &QTimer::timeout, this, &StudioBackend::onSlowPollTick);

    frame_timer_.start(16);
    poll_timer_.start(1000);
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

void StudioBackend::on60FpsTick() {
    ++tick_phase_;
    if (wf_xdp_.size() >= 120) wf_xdp_.removeFirst();
    if (wf_cbf_.size() >= 120) wf_cbf_.removeFirst();
    if (wf_lat_.size() >= 120) wf_lat_.removeFirst();

    const double ov_sample = std::max(4.0, latest_ov_us_ + 0.85 * std::sin(static_cast<double>(tick_phase_) * 0.14));
    const double cbf_sample = std::max(0.05, latest_cbf_h_ + 0.012 * std::cos(static_cast<double>(tick_phase_) * 0.09));
    wf_xdp_.append(latest_xdp_drops_);
    wf_cbf_.append(cbf_sample);
    wf_lat_.append(ov_sample);

    double peak = 25.0;
    for (const auto& v : wf_lat_) peak = std::max(peak, v.toDouble());
    max_lat_axis_ = std::ceil((peak * 1.35) / 10.0) * 10.0;

    emit waveformTick();
}

void StudioBackend::onSlowPollTick() {
    pollManagerNow();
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
        status_banner_ = "Disconnected from " + manager_addr_ + " — awaiting sentinel-managerd";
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
        m["honeynetLures"] = static_cast<qulonglong>(n.latest_metrics().honeynet_lures_total());
        m["ramMb"] = static_cast<double>(n.latest_metrics().ram_usage_mb());
        m["ovUs"] = static_cast<double>(n.latest_metrics().openvino_infer_p99_us());
        total_drops += static_cast<double>(n.latest_metrics().ebpf_packets_dropped());
        if (n.latest_metrics().openvino_infer_p99_us() > 0.0f) {
            latest_ov_us_ = static_cast<double>(n.latest_metrics().openvino_infer_p99_us());
        }
        nodes.append(m);
    }
    fleet_nodes_ = nodes;
    latest_xdp_drops_ = total_drops;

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

    status_banner_ = QString("CONNECTED %1  |  Sovereign OpenVINO Runtime  |  $0.00 Cloud Egress").arg(manager_addr_);
    pollHttpsSnapshot();
    emit stateUpdated();
}

void StudioBackend::pollHttpsSnapshot() {
    fetchHttpsJson("/api/v1/health", [this](const QByteArray& raw) {
        try {
            auto j = nlohmann::json::parse(raw.constData(), raw.constData() + raw.size());
            slab_intact_ = j.value("slab_intact", true);
            slab_records_ = j.value("slab_records", 0);
            emit stateUpdated();
        } catch (...) {}
    });

    fetchHttpsJson("/api/v1/incidents", [this](const QByteArray& raw) {
        try {
            auto j = nlohmann::json::parse(raw.constData(), raw.constData() + raw.size());
            total_raw_alerts_ = j.value("total_raw_alerts", 0);
            compression_ratio_ = j.value("compression_ratio", 1.0);
            QVariantList list;
            for (const auto& inc : j["incidents"]) {
                QVariantMap im;
                im["incidentId"] = QString::fromStdString(inc.value("incident_id", ""));
                im["attackerIp"] = QString::fromStdString(inc.value("attacker_ip", ""));
                im["rawAlerts"] = inc.value("raw_alerts", 0);
                im["stages"] = inc.value("stages", 0);
                im["status"] = QString::fromStdString(inc.value("status", "CONTAINED"));

                QVariantList xai;
                if (inc.contains("xai_drivers") && inc["xai_drivers"].is_array()) {
                    for (const auto& d : inc["xai_drivers"]) {
                        QVariantMap dm;
                        dm["feature"] = QString::fromStdString(d.value("feature", ""));
                        dm["pct"] = d.value("pct", 0.0);
                        dm["observed"] = QString::fromStdString(d.value("observed", ""));
                        xai.append(dm);
                    }
                }
                im["xaiDrivers"] = xai;

                QVariantMap cf;
                if (inc.contains("counterfactual") && inc["counterfactual"].is_object()) {
                    const auto& c = inc["counterfactual"];
                    cf["feasible"] = c.value("feasible", true);
                    cf["preMargin"] = c.value("pre_margin", 0.0);
                    cf["postMargin"] = c.value("post_margin", 0.45);
                    latest_cbf_h_ = cf["postMargin"].toDouble();
                    QVariantList sp;
                    if (c.contains("setpoints") && c["setpoints"].is_array()) {
                        for (const auto& v : c["setpoints"]) sp.append(v.get<double>());
                    }
                    cf["setpoints"] = sp;
                }
                im["counterfactual"] = cf;
                list.append(im);
            }
            incidents_ = list;
            total_incidents_ = list.size();
            emit stateUpdated();
        } catch (...) {}
    });

    fetchHttpsJson("/api/v1/ota/status", [this](const QByteArray& raw) {
        try {
            auto j = nlohmann::json::parse(raw.constData(), raw.constData() + raw.size());
            QVariantMap m;
            m["slot"] = QString::fromStdString(j.value("slot", "anomaly_bvae"));
            m["active_fleet_version"] = QString::fromStdString(j.value("active_fleet_version", "v1.0.0-baseline"));
            m["candidate_version"] = QString::fromStdString(j.value("candidate_version", ""));
            m["stage"] = j.value("stage", 3);
            m["healthy_canary_reports"] = j.value("healthy_canary_reports", 0);
            m["rolled_back"] = j.value("rolled_back", false);
            m["last_event"] = QString::fromStdString(j.value("last_event", ""));
            ota_status_ = m;
            emit stateUpdated();
        } catch (...) {}
    });

    fetchHttpsJson("/api/v1/forge/telemetry", [this](const QByteArray& raw) {
        try {
            auto j = nlohmann::json::parse(raw.constData(), raw.constData() + raw.size());
            QVariantList list;
            for (const auto& e : j["epochs"]) {
                QVariantMap m;
                m["epoch"] = e.value("epoch", 0);
                m["totalEpochs"] = e.value("total_epochs", 0);
                m["loss"] = e.value("train_loss", 0.0);
                m["f1"] = e.value("val_f1", 0.0);
                m["recall"] = e.value("val_recall", 0.0);
                m["fqr"] = e.value("val_fqr_pct", 0.0);
                m["elapsed"] = e.value("elapsed_sec", 0.0);
                m["version"] = QString::fromStdString(e.value("version", "v2"));
                list.append(m);
            }
            forge_epochs_ = list;
            emit stateUpdated();
        } catch (...) {}
    });

    fetchHttpsJson("/api/v1/slab/recent", [this](const QByteArray& raw) {
        try {
            auto j = nlohmann::json::parse(raw.constData(), raw.constData() + raw.size());
            slab_head_ = QString::fromStdString(j.value("head", ""));
            QVariantList list;
            for (const auto& r : j["records"]) {
                QVariantMap m;
                m["seq"] = r.value("seq", 0);
                m["nodeId"] = QString::fromStdString(r.value("node_id", ""));
                m["eventType"] = QString::fromStdString(r.value("event_type", ""));
                m["sha256"] = QString::fromStdString(r.value("sha256", ""));
                m["payload"] = QString::fromStdString(r.value("payload", ""));
                list.prepend(m);
            }
            slab_records_list_ = list;
            emit stateUpdated();
        } catch (...) {}
    });

    fetchHttpsJson("/api/v1/compliance", [this](const QByteArray& raw) {
        try {
            auto j = nlohmann::json::parse(raw.constData(), raw.constData() + raw.size());
            compliance_overall_pct_ = j.value("overall_readiness_pct", 100.0);
            QVariantList list;
            for (const auto& f : j["frameworks"]) {
                QVariantMap m;
                m["id"] = QString::fromStdString(f.value("id", ""));
                m["framework"] = QString::fromStdString(f.value("framework", ""));
                m["readinessPct"] = f.value("readiness_pct", 100.0);
                m["status"] = QString::fromStdString(f.value("status", "COMPLIANT"));
                m["evidence"] = QString::fromStdString(f.value("evidence", ""));
                list.append(m);
            }
            compliance_frameworks_ = list;
            emit stateUpdated();
        } catch (...) {}
    });
}

void StudioBackend::sendCopilotPrompt(const QString& prompt) {
    if (prompt.trimmed().isEmpty()) return;
    QVariantMap u;
    u["role"] = "analyst";
    u["verdict"] = "ANALYST QUERY";
    u["risk"] = 0.0;
    u["latencyUs"] = 0.0;
    u["text"] = prompt;
    copilot_log_.append(u);
    emit copilotUpdated();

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
        r["verdict"] = QString::fromStdString(tok.guardrail_verdict());
        r["risk"] = static_cast<double>(tok.trism_risk_score());
        r["latencyUs"] = static_cast<double>(tok.guardrail_latency_us());
        r["text"] = QString::fromStdString(tok.token_chunk());
        copilot_log_.append(r);
    }
    if (!got) {
        QVariantMap err;
        err["role"] = "blocked";
        err["verdict"] = "MANAGER OFFLINE";
        err["risk"] = 0.0;
        err["latencyUs"] = 0.0;
        err["text"] = "Unable to reach Manager gRPC on " + manager_addr_;
        copilot_log_.append(err);
    }
    emit copilotUpdated();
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

} // namespace sentinel_studio
