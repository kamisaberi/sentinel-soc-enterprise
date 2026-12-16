import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import "../components"

ColumnLayout {
    spacing: 14

    // Hero KPI Row
    RowLayout {
        Layout.fillWidth: true
        spacing: 12
        Repeater {
            model: [
                { title: "ENROLLED FLEET NODES", val: studioBackend.activeSeats + " / " + studioBackend.licensedSeats, sub: "mTLS / OpenVINO Active", col: "#38bdf8" },
                { title: "CORRELATED KILL-CHAINS", val: studioBackend.totalIncidents + " (" + studioBackend.compressionRatio.toFixed(0) + "x)", sub: studioBackend.totalRawAlerts + " raw alerts compressed", col: "#f43f5e" },
                { title: "OPENVINO INFERENCE LATENCY", val: studioBackend.latestOpenVinoUs.toFixed(2) + " us", sub: "Zero-alloc C++20 runtime", col: "#10b981" },
                { title: "TRISM AI SAFETY SHIELD", val: studioBackend.trismBlocked + " Blocked", sub: "UPAR: " + studioBackend.trismUparPct.toFixed(2) + "% | .slab: " + (studioBackend.slabIntact ? "INTACT" : "ALERT"), col: "#a78bfa" }
            ]
            delegate: GlassCard {
                Layout.fillWidth: true
                height: 92
                ColumnLayout {
                    anchors.fill: parent
                    anchors.margins: 14
                    spacing: 3
                    Text { text: modelData.title; color: "#64748b"; font.pixelSize: 10; font.bold: true; font.letterSpacing: 0.8 }
                    Text { text: modelData.val; color: modelData.col; font.family: "Monospace"; font.pixelSize: 22; font.bold: true }
                    Text { text: modelData.sub; color: "#94a3b8"; font.pixelSize: 11 }
                }
            }
        }
    }

    // Live Enrolled Fleet Host Cards (VM-2 Canary + VM-3 OT/CPS)
    GlassCard {
        Layout.fillWidth: true
        implicitHeight: 158
        ColumnLayout {
            anchors.fill: parent
            anchors.margins: 14
            spacing: 10
            RowLayout {
                Layout.fillWidth: true
                Text { text: "LIVE PROTECTED VM FLEET POSTURE"; color: "#cbd5e1"; font.pixelSize: 12; font.bold: true; font.letterSpacing: 0.8 }
                Item { Layout.fillWidth: true }
                Text { text: "OTA Fleet Model: " + (studioBackend.otaStatus.active_fleet_version || "v1.0.0"); color: "#38bdf8"; font.family: "Monospace"; font.pixelSize: 11 }
            }
            RowLayout {
                Layout.fillWidth: true
                Layout.fillHeight: true
                spacing: 12
                Repeater {
                    model: studioBackend.fleetNodes
                    delegate: Rectangle {
                        Layout.fillWidth: true
                        Layout.fillHeight: true
                        radius: 8
                        color: "#0a101e"
                        border.color: modelData.online ? "#1d3557" : "#4c1d24"
                        ColumnLayout {
                            anchors.fill: parent
                            anchors.margins: 12
                            spacing: 6
                            RowLayout {
                                Layout.fillWidth: true
                                Rectangle { width: 9; height: 9; radius: 5; color: modelData.online ? "#10b981" : "#f43f5e" }
                                Text { text: modelData.nodeId; color: "#f8fafc"; font.bold: true; font.pixelSize: 13 }
                                Item { Layout.fillWidth: true }
                                Rectangle {
                                    radius: 4
                                    color: modelData.cohort === "canary" ? "#2e1f4d" : "#0b2e3a"
                                    implicitWidth: cLbl.implicitWidth + 12; implicitHeight: 20
                                    Text { id: cLbl; anchors.centerIn: parent; text: modelData.cohort.toUpperCase(); color: modelData.cohort === "canary" ? "#c4b5fd" : "#7dd3fc"; font.pixelSize: 10; font.bold: true }
                                }
                            }
                            RowLayout {
                                Layout.fillWidth: true
                                spacing: 14
                                Text { text: "Model: " + modelData.modelVersion; color: "#38bdf8"; font.family: "Monospace"; font.pixelSize: 11 }
                                Text { text: "XDP Drops: " + modelData.xdpDrops; color: "#cbd5e1"; font.family: "Monospace"; font.pixelSize: 11 }
                                Text { text: "W^X Kills: " + modelData.wxKills; color: "#f43f5e"; font.family: "Monospace"; font.pixelSize: 11; font.bold: true }
                                Text { text: "CBF Blocks: " + modelData.cbfBlocks; color: "#f59e0b"; font.family: "Monospace"; font.pixelSize: 11 }
                                Text { text: "HoneyNet: " + modelData.honeynetLures; color: "#a78bfa"; font.family: "Monospace"; font.pixelSize: 11 }
                                Item { Layout.fillWidth: true }
                                Text { text: modelData.ramMb.toFixed(1) + " MB"; color: "#10b981"; font.family: "Monospace"; font.pixelSize: 11 }
                            }
                        }
                    }
                }
                Text {
                    visible: studioBackend.fleetNodes.length === 0
                    text: "Awaiting Client VM heartbeats (VM-2 & VM-3)..."
                    color: "#64748b"
                    font.pixelSize: 13
                }
            }
        }
    }

    // Auto-Scaling 60 FPS Multi-Channel Telemetry Oscilloscope
    GlassCard {
        Layout.fillWidth: true
        Layout.fillHeight: true
        ColumnLayout {
            anchors.fill: parent
            anchors.margins: 14
            spacing: 8
            RowLayout {
                Layout.fillWidth: true
                Text { text: "LIVE 60 FPS DETERMINISTIC TELEMETRY OSCILLOSCOPE"; color: "#cbd5e1"; font.pixelSize: 12; font.bold: true; font.letterSpacing: 0.8 }
                Item { Layout.fillWidth: true }
                Rectangle { width: 10; height: 3; color: "#38bdf8" }
                Text { text: "OpenVINO Latency (" + studioBackend.latestOpenVinoUs.toFixed(1) + " us)"; color: "#38bdf8"; font.family: "Monospace"; font.pixelSize: 11 }
                Rectangle { width: 10; height: 3; color: "#10b981" }
                Text { text: "Nagumo CBF h(x) (" + studioBackend.latestCbfMargin.toFixed(3) + ")"; color: "#10b981"; font.family: "Monospace"; font.pixelSize: 11 }
            }

            Rectangle {
                Layout.fillWidth: true
                Layout.fillHeight: true
                radius: 8
                color: "#070b14"
                border.color: "#162038"

                Canvas {
                    id: scopeCanvas
                    anchors.fill: parent
                    anchors.margins: 10
                    onPaint: {
                        var ctx = getContext("2d");
                        ctx.clearRect(0, 0, width, height);
                        var padL = 44;
                        var plotW = width - padL - 8;
                        var plotH = height - 16;
                        var topY = 8;
                        var maxLat = studioBackend.maxLatencyAxis;

                        // Grid + Dynamic Axis Labels
                        ctx.font = "10px monospace";
                        for (var g = 0; g <= 4; ++g) {
                            var gy = topY + (plotH / 4.0) * g;
                            ctx.strokeStyle = "#16223a";
                            ctx.lineWidth = 1;
                            ctx.beginPath(); ctx.moveTo(padL, gy); ctx.lineTo(padL + plotW, gy); ctx.stroke();
                            var lbl = Math.round(maxLat * (1.0 - g / 4.0)) + "us";
                            ctx.fillStyle = "#64748b";
                            ctx.fillText(lbl, 4, gy + 3);
                        }

                        // CBF Safety Margin h(x) [0..1]
                        var cbf = studioBackend.waveformCbf;
                        if (cbf.length > 1) {
                            ctx.strokeStyle = "#10b981";
                            ctx.lineWidth = 2;
                            ctx.beginPath();
                            for (var i = 0; i < cbf.length; ++i) {
                                var cx = padL + (i / (cbf.length - 1)) * plotW;
                                var cy = topY + plotH - Math.min(1.0, Math.max(0.0, cbf[i])) * plotH;
                                if (i === 0) ctx.moveTo(cx, cy); else ctx.lineTo(cx, cy);
                            }
                            ctx.stroke();
                        }

                        // Auto-Scaled OpenVINO Latency Trace + Area Fill
                        var lat = studioBackend.waveformLatency;
                        if (lat.length > 1) {
                            ctx.strokeStyle = "#38bdf8";
                            ctx.lineWidth = 2.2;
                            ctx.beginPath();
                            for (var j = 0; j < lat.length; ++j) {
                                var lx = padL + (j / (lat.length - 1)) * plotW;
                                var ly = topY + plotH - Math.min(1.0, Math.max(0.0, lat[j] / maxLat)) * plotH;
                                if (j === 0) ctx.moveTo(lx, ly); else ctx.lineTo(lx, ly);
                            }
                            ctx.stroke();
                        }
                    }
                    Connections {
                        target: studioBackend
                        function onWaveformTick() { scopeCanvas.requestPaint(); }
                    }
                }
            }
        }
    }
}
