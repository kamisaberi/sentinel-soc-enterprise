import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ColumnLayout {
    spacing: 14

    // Canary Pipeline Stepper
    GlassCard {
        Layout.fillWidth: true
        implicitHeight: 118
        ColumnLayout {
            anchors.fill: parent
            anchors.margins: 14
            spacing: 10
            RowLayout {
                Layout.fillWidth: true
                Text { text: "AUTONOMOUS XINFER-FORGE NNCF INT8 & CANARY OTA PIPELINE"; color: "#cbd5e1"; font.pixelSize: 12; font.bold: true; font.letterSpacing: 0.8 }
                Item { Layout.fillWidth: true }
                ActionButton { text: "Launch Demo Fine-Tune (25 ep)"; fillColor: "#0c4a6e"; hoverColor: "#0284c7"; onClicked: studioBackend.launchForgeFinetune("accelerated_demo", 25) }
                ActionButton { text: "Launch Endurance Run (500 ep)"; onClicked: studioBackend.launchForgeFinetune("endurance_long", 500) }
            }
            RowLayout {
                Layout.fillWidth: true
                spacing: 10
                Repeater {
                    model: [
                        { step: "1. xinfer-forge Training", val: studioBackend.forgeEpochs.length > 0 ? ("Epoch " + studioBackend.forgeEpochs[studioBackend.forgeEpochs.length - 1].epoch + "/" + studioBackend.forgeEpochs[studioBackend.forgeEpochs.length - 1].totalEpochs) : "Idle" },
                        { step: "2. NNCF INT8 Promotion Gate", val: studioBackend.otaStatus.candidate_version !== "" ? "PASSED" : "Ready" },
                        { step: "3. Canary Cohort (VM-2)", val: "Reports: " + (studioBackend.otaStatus.healthy_canary_reports || 0) + " / 3" },
                        { step: "4. Production Fleet (VM-3)", val: studioBackend.otaStatus.active_fleet_version || "v1.0.0-baseline" }
                    ]
                    delegate: Rectangle {
                        Layout.fillWidth: true; height: 48; radius: 7; color: "#0a101e"; border.color: "#1e3a5f"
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

    // Live Convergence Chart + Epoch Table
    GlassCard {
        Layout.fillWidth: true
        Layout.preferredHeight: 240
        ColumnLayout {
            anchors.fill: parent; anchors.margins: 14; spacing: 8
            RowLayout {
                Layout.fillWidth: true
                Text { text: "REAL-TIME CONVERGENCE CURVES — Cyan: Training Loss | Emerald: Validation F1"; color: "#cbd5e1"; font.pixelSize: 12; font.bold: true }
                Item { Layout.fillWidth: true }
                Text { text: studioBackend.otaStatus.last_event || ""; color: "#10b981"; font.family: "Monospace"; font.pixelSize: 11 }
            }
            Rectangle {
                Layout.fillWidth: true; Layout.fillHeight: true; radius: 8; color: "#070b14"; border.color: "#162038"
                Canvas {
                    id: forgeCanvas
                    anchors.fill: parent; anchors.margins: 10
                    onPaint: {
                        var ctx = getContext("2d");
                        ctx.clearRect(0, 0, width, height);
                        var eps = studioBackend.forgeEpochs;
                        if (eps.length < 2) return;
                        ctx.strokeStyle = "#16223a"; ctx.lineWidth = 1;
                        for (var g = 1; g < 4; ++g) {
                            var y = (height / 4.0) * g;
                            ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(width, y); ctx.stroke();
                        }
                        ctx.strokeStyle = "#38bdf8"; ctx.lineWidth = 2.2; ctx.beginPath();
                        for (var i = 0; i < eps.length; ++i) {
                            var x = (i / (eps.length - 1)) * width;
                            var ly = height - Math.min(1.0, eps[i].loss) * (height - 16) - 8;
                            if (i === 0) ctx.moveTo(x, ly); else ctx.lineTo(x, ly);
                        }
                        ctx.stroke();

                        ctx.strokeStyle = "#10b981"; ctx.lineWidth = 2.2; ctx.beginPath();
                        for (var j = 0; j < eps.length; ++j) {
                            var fx = (j / (eps.length - 1)) * width;
                            var fy = height - Math.min(1.0, eps[j].f1) * (height - 16) - 8;
                            if (j === 0) ctx.moveTo(fx, fy); else ctx.lineTo(fx, fy);
                        }
                        ctx.stroke();
                    }
                    Connections {
                        target: studioBackend
                        function onStateUpdated() { forgeCanvas.requestPaint(); }
                    }
                }
            }
        }
    }

    GlassCard {
        Layout.fillWidth: true
        Layout.fillHeight: true
        ColumnLayout {
            anchors.fill: parent; anchors.margins: 14; spacing: 8
            Text { text: "EPOCH TELEMETRY LEDGER"; color: "#cbd5e1"; font.pixelSize: 12; font.bold: true }
            ListView {
                Layout.fillWidth: true; Layout.fillHeight: true; clip: true; spacing: 4
                model: studioBackend.forgeEpochs
                delegate: Rectangle {
                    width: ListView.view.width; height: 32; radius: 5; color: "#0a101e"
                    RowLayout {
                        anchors.fill: parent; anchors.leftMargin: 10; anchors.rightMargin: 10
                        Text { text: modelData.version; color: "#a78bfa"; font.family: "Monospace"; font.pixelSize: 11; Layout.preferredWidth: 160 }
                        Text { text: "Epoch " + modelData.epoch + "/" + modelData.totalEpochs; color: "#f8fafc"; font.family: "Monospace"; font.pixelSize: 11; Layout.preferredWidth: 130 }
                        Text { text: "Loss " + modelData.loss.toFixed(4); color: "#38bdf8"; font.family: "Monospace"; font.pixelSize: 11; Layout.preferredWidth: 120 }
                        Text { text: "F1 " + modelData.f1.toFixed(4); color: "#10b981"; font.family: "Monospace"; font.pixelSize: 11; Layout.preferredWidth: 110 }
                        Text { text: "FQR " + modelData.fqr.toFixed(2) + "%"; color: "#f59e0b"; font.family: "Monospace"; font.pixelSize: 11; Layout.preferredWidth: 110 }
                        Text { text: modelData.elapsed.toFixed(1) + "s"; color: "#64748b"; font.family: "Monospace"; font.pixelSize: 11; Layout.fillWidth: true }
                    }
                }
            }
        }
    }
}
