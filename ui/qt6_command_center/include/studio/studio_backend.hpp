#pragma once

#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QObject>
#include <QString>
#include <QTimer>
#include <QVariantList>
#include <QVariantMap>

#include <atomic>

namespace sentinel_studio {

class StudioBackend : public QObject {
    Q_OBJECT

    Q_PROPERTY(QString managerAddr READ managerAddr WRITE setManagerAddr NOTIFY managerAddrChanged)
    Q_PROPERTY(bool connected READ connected NOTIFY stateUpdated)
    Q_PROPERTY(int activeSeats READ activeSeats NOTIFY stateUpdated)
    Q_PROPERTY(int licensedSeats READ licensedSeats NOTIFY stateUpdated)
    Q_PROPERTY(int totalIncidents READ totalIncidents NOTIFY stateUpdated)
    Q_PROPERTY(int totalRawAlerts READ totalRawAlerts NOTIFY stateUpdated)
    Q_PROPERTY(double compressionRatio READ compressionRatio NOTIFY stateUpdated)
    Q_PROPERTY(double trismUparPct READ trismUparPct NOTIFY stateUpdated)
    Q_PROPERTY(int trismBlocked READ trismBlocked NOTIFY stateUpdated)
    Q_PROPERTY(int trismPrompts READ trismPrompts NOTIFY stateUpdated)
    Q_PROPERTY(bool slabIntact READ slabIntact NOTIFY stateUpdated)
    Q_PROPERTY(int slabRecords READ slabRecords NOTIFY stateUpdated)
    Q_PROPERTY(QString slabHead READ slabHead NOTIFY stateUpdated)

    Q_PROPERTY(double latestOpenVinoUs READ latestOpenVinoUs NOTIFY waveformTick)
    Q_PROPERTY(double latestCbfMargin READ latestCbfMargin NOTIFY waveformTick)
    Q_PROPERTY(double latestXdpDrops READ latestXdpDrops NOTIFY waveformTick)
    Q_PROPERTY(double maxLatencyAxis READ maxLatencyAxis NOTIFY waveformTick)

    Q_PROPERTY(QVariantList fleetNodes READ fleetNodes NOTIFY stateUpdated)
    Q_PROPERTY(QVariantList incidents READ incidents NOTIFY stateUpdated)
    Q_PROPERTY(QVariantList waveformXdp READ waveformXdp NOTIFY waveformTick)
    Q_PROPERTY(QVariantList waveformCbf READ waveformCbf NOTIFY waveformTick)
    Q_PROPERTY(QVariantList waveformLatency READ waveformLatency NOTIFY waveformTick)
    Q_PROPERTY(QVariantList forgeEpochs READ forgeEpochs NOTIFY stateUpdated)
    Q_PROPERTY(QVariantMap otaStatus READ otaStatus NOTIFY stateUpdated)
    Q_PROPERTY(QVariantList slabRecordsList READ slabRecordsList NOTIFY stateUpdated)
    Q_PROPERTY(QVariantList complianceFrameworks READ complianceFrameworks NOTIFY stateUpdated)
    Q_PROPERTY(double complianceOverallPct READ complianceOverallPct NOTIFY stateUpdated)
    Q_PROPERTY(QVariantList copilotLog READ copilotLog NOTIFY copilotUpdated)
    Q_PROPERTY(QString statusBanner READ statusBanner NOTIFY stateUpdated)

public:
    explicit StudioBackend(QObject* parent = nullptr);
    ~StudioBackend() override;

    QString managerAddr() const { return manager_addr_; }
    void setManagerAddr(const QString& addr);

    bool connected() const { return connected_.load(); }
    int activeSeats() const { return active_seats_; }
    int licensedSeats() const { return licensed_seats_; }
    int totalIncidents() const { return total_incidents_; }
    int totalRawAlerts() const { return total_raw_alerts_; }
    double compressionRatio() const { return compression_ratio_; }
    double trismUparPct() const { return trism_upar_pct_; }
    int trismBlocked() const { return trism_blocked_; }
    int trismPrompts() const { return trism_prompts_; }
    bool slabIntact() const { return slab_intact_; }
    int slabRecords() const { return slab_records_; }
    QString slabHead() const { return slab_head_; }

    double latestOpenVinoUs() const { return latest_ov_us_; }
    double latestCbfMargin() const { return latest_cbf_h_; }
    double latestXdpDrops() const { return latest_xdp_drops_; }
    double maxLatencyAxis() const { return max_lat_axis_; }

    QVariantList fleetNodes() const { return fleet_nodes_; }
    QVariantList incidents() const { return incidents_; }
    QVariantList waveformXdp() const { return wf_xdp_; }
    QVariantList waveformCbf() const { return wf_cbf_; }
    QVariantList waveformLatency() const { return wf_lat_; }
    QVariantList forgeEpochs() const { return forge_epochs_; }
    QVariantMap otaStatus() const { return ota_status_; }
    QVariantList slabRecordsList() const { return slab_records_list_; }
    QVariantList complianceFrameworks() const { return compliance_frameworks_; }
    double complianceOverallPct() const { return compliance_overall_pct_; }
    QVariantList copilotLog() const { return copilot_log_; }
    QString statusBanner() const { return status_banner_; }

    Q_INVOKABLE void pollManagerNow();
    Q_INVOKABLE void sendCopilotPrompt(const QString& prompt);
    Q_INVOKABLE void launchForgeFinetune(const QString& profile, int epochs);

signals:
    void managerAddrChanged();
    void stateUpdated();
    void waveformTick();
    void copilotUpdated();

private slots:
    void on60FpsTick();
    void onSlowPollTick();

private:
    QString managerHttpsBase() const;
    void fetchHttpsJson(const QString& path, std::function<void(const QByteArray&)> on_ok);
    void pollHttpsSnapshot();

    QString manager_addr_ = "127.0.0.1:50051";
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

    double latest_ov_us_ = 8.0;
    double latest_cbf_h_ = 0.45;
    double latest_xdp_drops_ = 0.0;
    double max_lat_axis_ = 120.0;
    uint64_t tick_phase_ = 0;

    QVariantList fleet_nodes_;
    QVariantList incidents_;
    QVariantList wf_xdp_;
    QVariantList wf_cbf_;
    QVariantList wf_lat_;
    QVariantList forge_epochs_;
    QVariantMap ota_status_;
    QVariantList slab_records_list_;
    QVariantList compliance_frameworks_;
    double compliance_overall_pct_ = 100.0;
    QVariantList copilot_log_;
    QString status_banner_ = "Initializing Sovereign OpenVINO Command Center...";

    QNetworkAccessManager nam_;
    QTimer frame_timer_;
    QTimer poll_timer_;
};

} // namespace sentinel_studio
