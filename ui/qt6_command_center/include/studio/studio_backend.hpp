#pragma once

#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QObject>
#include <QString>
#include <QTimer>
#include <QVariantList>
#include <QVariantMap>

#include <atomic>
#include <functional>

namespace sentinel_studio {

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

    Q_INVOKABLE void pollManagerNow();
    Q_INVOKABLE void sendCopilotPrompt(const QString& prompt);
    Q_INVOKABLE void launchForgeFinetune(const QString& profile, int epochs);
    Q_INVOKABLE QString exportForensicDossier(const QString& fileUrl);
    Q_INVOKABLE QString savePolicyYaml(const QString& yamlText);
    Q_INVOKABLE QString loginOperator(const QString& user, const QString& pass);

signals:
    void managerAddrChanged();
    void snapshotUpdated();
    void telemetrySampled(int tick, double latencyUs, double cbfMarginScaled);

private slots:
    void onTelemetryTick();
    void onSlowPollTick();

private:
    QString managerHttpsBase() const;
    void fetchHttpsJson(const QString& path, std::function<void(const QByteArray&)> on_ok);
    void pollHttpsSnapshot();
    void rebuildSnapshotJson();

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

    QNetworkAccessManager nam_;
    QTimer sample_timer_;
    QTimer poll_timer_;
};

} // namespace sentinel_studio
