#pragma once

#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QObject>
#include <QString>
#include <QTimer>
#include <QVariantList>
#include <QVariantMap>

#include <atomic>
#include <cstdint>
#include <functional>
#include <vector>

namespace sentinel_studio {

struct ReplayTimelineRecord {
    uint64_t seq = 0;
    uint64_t timestamp_ns = 0;
    double t_rel_ms = 0.0;
    double t_visual_ms = 0.0;
    std::string node_id;
    std::string event_type;
    std::string sha256_short;
    std::string payload_raw;
};

class StudioBackend : public QObject {
    Q_OBJECT

    Q_PROPERTY(QString managerAddr READ managerAddr WRITE setManagerAddr NOTIFY managerAddrChanged)
    Q_PROPERTY(bool connected READ connected NOTIFY snapshotUpdated)
    Q_PROPERTY(int activeSeats READ activeSeats NOTIFY snapshotUpdated)
    Q_PROPERTY(int totalIncidents READ totalIncidents NOTIFY snapshotUpdated)
    Q_PROPERTY(int trismBlocked READ trismBlocked NOTIFY snapshotUpdated)
    Q_PROPERTY(double trismUparPct READ trismUparPct NOTIFY snapshotUpdated)
    Q_PROPERTY(int slabRecords READ slabRecords NOTIFY snapshotUpdated)
    Q_PROPERTY(QString slabHead READ slabHead NOTIFY snapshotUpdated)
    Q_PROPERTY(QString activeModelVersion READ activeModelVersion NOTIFY snapshotUpdated)
    Q_PROPERTY(QString statusBanner READ statusBanner NOTIFY snapshotUpdated)
    Q_PROPERTY(QString activeRoleLabel READ activeRoleLabel NOTIFY snapshotUpdated)
    Q_PROPERTY(QString snapshotJson READ snapshotJson NOTIFY snapshotUpdated)

    // 60 FPS Time-Travel Incident Replay properties
    Q_PROPERTY(bool replayMode READ replayMode NOTIFY replayStateChanged)
    Q_PROPERTY(bool replayPlaying READ replayPlaying NOTIFY replayStateChanged)
    Q_PROPERTY(double replayProgress READ replayProgress NOTIFY replayStateChanged)
    Q_PROPERTY(double replaySpeed READ replaySpeed NOTIFY replayStateChanged)
    Q_PROPERTY(int replayCursorSeq READ replayCursorSeq NOTIFY replayStateChanged)
    Q_PROPERTY(int replayTotalEvents READ replayTotalEvents NOTIFY replayStateChanged)
    Q_PROPERTY(QString replayTimeLabel READ replayTimeLabel NOTIFY replayStateChanged)
    Q_PROPERTY(QString replayEventLabel READ replayEventLabel NOTIFY replayStateChanged)
    Q_PROPERTY(QString replayMarkersJson READ replayMarkersJson NOTIFY replayStateChanged)

public:
    explicit StudioBackend(QObject* parent = nullptr);
    ~StudioBackend() override;

    QString managerAddr() const { return manager_addr_; }
    void setManagerAddr(const QString& addr);

    bool connected() const { return connected_.load(); }
    int activeSeats() const { return active_seats_; }
    int totalIncidents() const { return total_incidents_; }
    int trismBlocked() const { return trism_blocked_; }
    double trismUparPct() const { return trism_upar_pct_; }
    int slabRecords() const { return slab_records_; }
    QString slabHead() const { return slab_head_; }
    QString activeModelVersion() const { return active_model_version_; }
    QString statusBanner() const { return status_banner_; }
    QString activeRoleLabel() const { return active_role_label_; }
    QString snapshotJson() const { return snapshot_json_; }

    bool replayMode() const { return replay_mode_; }
    bool replayPlaying() const { return replay_playing_; }
    double replayProgress() const { return replay_progress_; }
    double replaySpeed() const { return replay_speed_; }
    int replayCursorSeq() const { return replay_cursor_seq_; }
    int replayTotalEvents() const { return static_cast<int>(replay_timeline_.size()); }
    QString replayTimeLabel() const { return replay_time_label_; }
    QString replayEventLabel() const { return replay_event_label_; }
    QString replayMarkersJson() const { return replay_markers_json_; }

    Q_INVOKABLE void pollManagerNow();
    Q_INVOKABLE void sendCopilotPrompt(const QString& prompt);
    Q_INVOKABLE void launchForgeFinetune(const QString& profile, int epochs);
    Q_INVOKABLE QString exportForensicDossier(const QString& fileUrl);
    Q_INVOKABLE QString exportRegulatoryPdf(const QString& fileUrl);
    Q_INVOKABLE QString savePolicyYaml(const QString& yamlText);
    Q_INVOKABLE QString loginOperator(const QString& user, const QString& pass);

    // 60 FPS Time-Travel Incident Replay Controls
    Q_INVOKABLE void enterReplayMode();
    Q_INVOKABLE void exitReplayMode();
    Q_INVOKABLE void toggleReplayPlay();
    Q_INVOKABLE void setReplaySpeed(double speed);
    Q_INVOKABLE void seekReplayProgress(double progress01);
    Q_INVOKABLE void stepReplayEvent(int delta);
    Q_INVOKABLE void jumpToFirstIncident();

signals:
    void managerAddrChanged();
    void snapshotUpdated();
    void telemetrySampled(int tick, double latencyUs, double cbfMarginScaled);
    void replayStateChanged();

private slots:
    void onTelemetryTick();
    void onSlowPollTick();
    void onReplayTick();

private:
    QString managerHttpsBase() const;
    void fetchHttpsJson(const QString& path, std::function<void(const QByteArray&)> on_ok);
    void pollHttpsSnapshot();
    void rebuildSnapshotJson();
    void parseTimelinePayload(const QByteArray& raw);
    void reconstructReplaySnapshot(double progress01);

    QString manager_addr_ = "10.50.0.10:50051";
    std::atomic<bool> connected_{false};
    int active_seats_ = 0;
    int licensed_seats_ = 64;
    int total_incidents_ = 0;
    int total_raw_alerts_ = 0;
    double compression_ratio_ = 1.0;
    double trism_upar_pct_ = 0.0;
    int trism_blocked_ = 0;
    int trism_prompts_ = 0;
    bool slab_intact_ = true;
    int slab_records_ = 0;
    QString slab_head_ = "awaiting sync...";
    QString active_model_version_ = "v1.0.0-baseline";
    QString status_banner_ = "Initializing Sovereign OpenVINO Command Center...";

    double latest_ov_us_ = 8.4;
    double latest_cbf_h_ = 0.458;
    int total_xdp_drops_ = 0;
    int total_wx_kills_ = 0;
    int total_cbf_blocks_ = 0;
    int total_honeynet_lures_ = 0;
    int sample_tick_ = 0;

    QByteArray fleet_raw_;
    QByteArray incidents_raw_;
    QByteArray ota_raw_;
    QByteArray forge_raw_;
    QByteArray slab_raw_;
    QByteArray compliance_raw_;
    QByteArray policy_raw_;
    QByteArray soar_raw_;
    QString auth_token_;
    QString active_role_label_ = "Role: Operator";
    QVariantList copilot_log_;
    QString snapshot_json_ = "{}";

    // Replay State
    bool replay_mode_ = false;
    bool replay_playing_ = false;
    double replay_progress_ = 0.0;
    double replay_speed_ = 1.0;
    double replay_actual_duration_ms_ = 0.0;
    double replay_visual_duration_ms_ = 8000.0;
    int replay_cursor_seq_ = 0;
    QString replay_head_sha_ = "awaiting sync...";
    bool replay_chain_intact_ = true;
    QString replay_time_label_ = "+00:00.000 / +00:00.000";
    QString replay_event_label_ = "Awaiting .slab timeline...";
    QString replay_markers_json_ = "[]";
    std::vector<ReplayTimelineRecord> replay_timeline_;

    QNetworkAccessManager nam_;
    QTimer sample_timer_;
    QTimer poll_timer_;
    QTimer replay_timer_;
};

} // namespace sentinel_studio