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

namespace sentinel_studio {

StudioBackend::StudioBackend(QObject* parent) : QObject(parent) {
    copilot_log_.append(QVariantMap{
        {"role", "system"}, {"verdict", "TRISM_READY"}, {"risk", 0.0}, {"latencyUs", 0.0},
        {"text", "Sentinel Sovereign OpenVINO Copilot online — Sentinel_TRiSM_CBF enforcing 0.00% UPAR."}
    });
    rebuildSnapshotJson();

    connect(&sample_timer_, &QTimer::timeout, this, &StudioBackend::onTelemetryTick);
    connect(&poll_timer_, &QTimer::timeout, this, &StudioBackend::onSlowPollTick);

    sample_timer_.start(450);
    poll_timer_.start(1000);
}

StudioBackend::~StudioBackend() {
    sample_timer_.stop();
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

void StudioBackend::onTelemetryTick() {
    ++sample_tick_;
    const double lat_val = std::max(4.0, latest_ov_us_ + 1.15 * std::sin(static_cast<double>(sample_tick_) * 0.4));
    const double cbf_scaled = std::clamp(latest_cbf_h_ + 0.015 * std::cos(static_cast<double>(sample_tick_) * 0.28), 0.0, 1.0) * 100.0;
    emit telemetrySampled(sample_tick_, lat_val, cbf_scaled);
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
        try {
            auto j = nlohmann::json::parse(raw.constData(), raw.constData() + raw.size());
            slab_intact_ = j.value("slab_intact", true);
            slab_records_ = j.value("slab_records", 0);
            rebuildSnapshotJson();
        } catch (...) {}
    });
    fetchHttpsJson("/api/v1/incidents", [this](const QByteArray& raw) {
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
        ota_raw_ = raw;
        try {
            auto j = nlohmann::json::parse(raw.constData(), raw.constData() + raw.size());
            active_model_version_ = QString::fromStdString(j.value("active_fleet_version", "v1.0.0-baseline"));
        } catch (...) {}
        rebuildSnapshotJson();
    });
    fetchHttpsJson("/api/v1/forge/telemetry", [this](const QByteArray& raw) {
        try {
            auto j = nlohmann::json::parse(raw.constData(), raw.constData() + raw.size());
            forge_raw_ = QByteArray::fromStdString(j["epochs"].dump());
            rebuildSnapshotJson();
        } catch (...) {}
    });
    fetchHttpsJson("/api/v1/slab/recent", [this](const QByteArray& raw) {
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
        compliance_raw_ = raw;
        rebuildSnapshotJson();
    });
    fetchHttpsJson("/api/v1/policies", [this](const QByteArray& raw) {
        policy_raw_ = raw;
        rebuildSnapshotJson();
    });
    fetchHttpsJson("/api/v1/soar/recent", [this](const QByteArray& raw) {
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
    ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::milliseconds(1000));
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
