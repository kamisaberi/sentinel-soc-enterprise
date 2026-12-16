import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import QtCharts
import "../components"

ColumnLayout {
    spacing: 12

    function syncForgeChart() {
        lossSeries.clear();
        f1Series.clear();
        var eps = studioBackend.forgeEpochs;
        if (eps.length === 0) return;
        for (var i = 0; i < eps.length; ++i) {
            lossSeries.append(eps[i].epoch, Math.min(1.0, eps[i].loss));
            f1Series.append(eps[i].epoch, Math.min(1.0, eps[i].f1));
        }
        forgeAxisX.max = Math.max(10, eps[eps.length - 1].totalEpochs);
    }

    Connections { target: studioBackend; function onStateUpdated() { syncForgeChart(); } }
    Component.onCompleted: syncForgeChart()

    // Canary Rollout Stepper & Controls
    GlassCard {
        Layout.fillWidth: true; implicitHeight: 124
        ColumnLayout {
            anchors.fill: parent; anchors.margins: 12; spacing: 10
            RowLayout {
                Layout.fillWidth: true; spacing: 10
                Text { text: "XINFER-FORGE OPENVINO + NNCF 3.5.0 INT8 & CANARY OTA PIPELINE"; color: "#cbd5e1"; font.pixelSize: 12; font.bold: true }
                Item { Layout.fillWidth: true }
                Text { text: "Epochs:"; color: "#94a3b8"; font.pixelSize: 12 }
                SpinBox { id: epochSpin; from: 10; to: 2000; stepSize: 25; value: 25 }
                Button { text: "Run Demo"; highlighted: true; onClicked: studioBackend.launchForgeFinetune("accelerated_demo", epochSpin.value) }
                Button { text: "Run Endurance (500 ep)"; onClicked: studioBackend.launchForgeFinetune("endurance_long", 500) }
            }
            RowLayout {
                Layout.fillWidth: true; spacing: 10
                Repeater {
                    model: [
                        { step: "1. xinfer-forge Training", val: studioBackend.forgeEpochs.length > 0 ? ("Epoch " + studioBackend.forgeEpochs[studioBackend.forgeEpochs.length - 1].epoch + "/" + studioBackend.forgeEpochs[studioBackend.forgeEpochs.length - 1].totalEpochs) : "Idle" },
                        { step: "2. NNCF INT8 Promotion Gate", val: studioBackend.otaStatus.candidate_version !== "" ? "PASSED" : "Standby" },
                        { step: "3. Canary Cohort (VM-2)", val: "Healthy Reports: " + (studioBackend.otaStatus.healthy_canary_reports || 0) + " / 3" },
                        { step: "4. Production Fleet (VM-3)", val: studioBackend.otaStatus.active_fleet_version || "v1.0.0-baseline" }
                    ]
                    delegate: Rectangle {
                        Layout.fillWidth: true; height: 48; radius: 7; color: "#070b14"; border.color: "#1e3a5f"
                        ColumnLayout {
                            anchors.fill: parent; anchors.margins: 8; spacing: 2
                            Text { text: modelData.step; color: "#94a3b8"; font.pixelSize: 10; font.bold: true }
                            Text { text: modelData.val; color: "#38bdf8"; font.family: "Monospace"; font.bold: true; font.pixelSize: 12 }
                        }
                    }
                }
            }
        }
    }

    // Real QtCharts Convergence Curve
    GlassCard {
        Layout.fillWidth: true; Layout.preferredHeight: 270
        ChartView {
            id: forgeChart
            anchors.fill: parent
            title: "Live Training Loss & Validation F1 Convergence (" + (studioBackend.otaStatus.last_event || "Ready") + ")"
            titleColor: "#cbd5e1"; titleFont.pixelSize: 12; titleFont.bold: true
            backgroundColor: "transparent"
            legend.alignment: Qt.AlignTop
            legend.labelColor: "#cbd5e1"
            antialiasing: true

            ValueAxis { id: forgeAxisX; min: 1; max: 30; tickCount: 6; labelsColor: "#64748b"; gridLineColor: "#16223a"; titleText: "<font color='#64748b'>Epoch</font>" }
            ValueAxis { id: forgeAxisY; min: 0; max: 1.05; tickCount: 5; labelsColor: "#94a3b8"; gridLineColor: "#16223a" }

            SplineSeries { id: lossSeries; name: "Training Loss"; axisX: forgeAxisX; axisY: forgeAxisY; color: "#38bdf8"; width: 2.5 }
            SplineSeries { id: f1Series; name: "Validation F1"; axisX: forgeAxisX; axisY: forgeAxisY; color: "#10b981"; width: 2.5 }
        }
    }

    // Epoch Telemetry Ledger
    GlassCard {
        Layout.fillWidth: true; Layout.fillHeight: true
        ColumnLayout {
            anchors.fill: parent; anchors.margins: 12; spacing: 6
            Text { text: "EPOCH TELEMETRY LEDGER"; color: "#cbd5e1"; font.pixelSize: 11; font.bold: true }
            ListView {
                Layout.fillWidth: true; Layout.fillHeight: true; clip: true; spacing: 4
                ScrollBar.vertical: ScrollBar {}
                model: studioBackend.forgeEpochs
                delegate: Rectangle {
                    width: ListView.view.width; height: 30; radius: 5; color: "#070b14"
                    RowLayout {
                        anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10
                        Text { text: modelData.version; color: "#a78bfa"; font.family: "Monospace"; font.pixelSize: 11; Layout.preferredWidth: 150 }
                        Text { text: "Epoch " + modelData.epoch + "/" + modelData.totalEpochs; color: "#f8fafc"; font.family: "Monospace"; font.pixelSize: 11; Layout.preferredWidth: 120 }
                        Text { text: "Loss " + modelData.loss.toFixed(4); color: "#38bdf8"; font.family: "Monospace"; font.pixelSize: 11; Layout.preferredWidth: 120 }
                        Text { text: "Val F1 " + modelData.f1.toFixed(4); color: "#10b981"; font.family: "Monospace"; font.pixelSize: 11; Layout.preferredWidth: 120 }
                        Text { text: "FQR " + modelData.fqr.toFixed(2) + "%"; color: "#f59e0b"; font.family: "Monospace"; font.pixelSize: 11; Layout.preferredWidth: 100 }
                        Text { text: modelData.elapsed.toFixed(1) + "s"; color: "#64748b"; font.family: "Monospace"; font.pixelSize: 11; Layout.fillWidth: true }
                    }
                }
            }
        }
    }
}
