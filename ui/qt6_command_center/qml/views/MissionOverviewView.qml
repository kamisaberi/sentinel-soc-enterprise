import QtQuick
import QtQuick.Controls
import QtQuick.Layouts
import QtQuick.Shapes
import QtCharts
import "../components"

ColumnLayout {
    spacing: 12

    // Row 1: 4 Executive Telemetry KPI Cards
    RowLayout {
        Layout.fillWidth: true
        spacing: 12
        Repeater {
            model: [
                { title: "ENROLLED FLEET NODES", val: studioBackend.activeSeats + " / " + studioBackend.licensedSeats, sub: "mTLS + OpenVINO C++20", col: "#38bdf8", border: "#1b3a5c" },
                { title: "CORRELATED KILL-CHAINS", val: studioBackend.totalIncidents + " (" + studioBackend.compressionRatio.toFixed(0) + "x)", sub: studioBackend.totalRawAlerts + " raw alerts compressed", col: "#f43f5e", border: "#4f182a" },
                { title: "OPENVINO INFER LATENCY", val: studioBackend.latestOpenVinoUs.toFixed(2) + " us", sub: "Zero-alloc inference path", col: "#10b981", border: "#124536" },
                { title: "TRISM AI SAFETY SHIELD", val: studioBackend.trismBlocked + " Blocked", sub: "UPAR " + studioBackend.trismUparPct.toFixed(2) + "% | .slab " + (studioBackend.slabIntact ? "INTACT" : "ALERT"), col: "#a78bfa", border: "#32255c" }
            ]
            delegate: GlassCard {
                Layout.fillWidth: true; height: 86; accentBorder: modelData.border
                ColumnLayout {
                    anchors.fill: parent; anchors.margins: 12; spacing: 3
                    Text { text: modelData.title; color: "#64748b"; font.pixelSize: 10; font.bold: true; font.letterSpacing: 0.8 }
                    Text { text: modelData.val; color: modelData.col; font.family: "Monospace"; font.pixelSize: 21; font.bold: true }
                    Text { text: modelData.sub; color: "#94a3b8"; font.pixelSize: 11 }
                }
            }
        }
    }

    // Row 2: Interactive 4-VM Topology Graph + Live QtCharts Defense Breakdown Donut
    RowLayout {
        Layout.fillWidth: true
        Layout.preferredHeight: 235
        spacing: 12

        // Interactive Cyber-Physical 4-VM Topology Map
        GlassCard {
            Layout.fillWidth: true; Layout.fillHeight: true
            ColumnLayout {
                anchors.fill: parent; anchors.margins: 12; spacing: 6
                RowLayout {
                    Layout.fillWidth: true
                    Text { text: "4-VM VMWARE CYBER-PHYSICAL TOPOLOGY (10.50.0.0/24)"; color: "#cbd5e1"; font.pixelSize: 11; font.bold: true; font.letterSpacing: 0.8 }
                    Item { Layout.fillWidth: true }
                    Text { text: "OTA: " + (studioBackend.otaStatus.active_fleet_version || "v1.0.0"); color: "#38bdf8"; font.family: "Monospace"; font.pixelSize: 11 }
                }

                Item {
                    Layout.fillWidth: true; Layout.fillHeight: true

                    Shape {
                        anchors.fill: parent
                        ShapePath {
                            strokeColor: "#f43f5e"; strokeWidth: 2; strokeStyle: ShapePath.DashLine
                            startX: parent.width * 0.14; startY: parent.height * 0.50
                            PathLine { x: parent.width * 0.44; y: parent.height * 0.25 }
                        }
                        ShapePath {
                            strokeColor: "#f43f5e"; strokeWidth: 2; strokeStyle: ShapePath.DashLine
                            startX: parent.width * 0.14; startY: parent.height * 0.50
                            PathLine { x: parent.width * 0.44; y: parent.height * 0.75 }
                        }
                        ShapePath {
                            strokeColor: "#10b981"; strokeWidth: 2.5
                            startX: parent.width * 0.58; startY: parent.height * 0.25
                            PathLine { x: parent.width * 0.84; y: parent.height * 0.50 }
                        }
                        ShapePath {
                            strokeColor: "#38bdf8"; strokeWidth: 2.5
                            startX: parent.width * 0.58; startY: parent.height * 0.75
                            PathLine { x: parent.width * 0.84; y: parent.height * 0.50 }
                        }
                    }

                    // VM-4 Kali Node
                    Rectangle {
                        x: parent.width * 0.02; y: parent.height * 0.30; width: 170; height: 76; radius: 8
                        color: "#240a14"; border.color: "#f43f5e"; border.width: 1
                        ColumnLayout {
                            anchors.fill: parent; anchors.margins: 8; spacing: 2
                            Text { text: "VM-4 // KALI RED-TEAM"; color: "#fda4af"; font.pixelSize: 10; font.bold: true }
                            Text { text: "10.50.0.40"; color: "#f8fafc"; font.family: "Monospace"; font.bold: true; font.pixelSize: 12 }
                            Text { text: "Adversary Campaign Host"; color: "#94a3b8"; font.pixelSize: 10 }
                        }
                    }

                    // VM-2 Client #1 (Canary)
                    Rectangle {
                        x: parent.width * 0.36; y: parent.height * 0.05; width: 220; height: 76; radius: 8
                        color: "#0b1a2e"; border.color: "#38bdf8"; border.width: 1
                        ColumnLayout {
                            anchors.fill: parent; anchors.margins: 8; spacing: 2
                            Text { text: "VM-2 // IT KERNEL (CANARY)"; color: "#7dd3fc"; font.pixelSize: 10; font.bold: true }
                            Text { text: "10.50.0.20  |  eBPF + W^X"; color: "#f8fafc"; font.family: "Monospace"; font.bold: true; font.pixelSize: 11 }
                            Text { text: "W^X Kills: " + studioBackend.totalWxKills + " | XDP: " + studioBackend.totalXdpDrops; color: "#10b981"; font.family: "Monospace"; font.pixelSize: 10 }
                        }
                    }

                    // VM-3 Client #2 (OT/CPS)
                    Rectangle {
                        x: parent.width * 0.36; y: parent.height * 0.56; width: 220; height: 76; radius: 8
                        color: "#0b1a2e"; border.color: "#a78bfa"; border.width: 1
                        ColumnLayout {
                            anchors.fill: parent; anchors.margins: 8; spacing: 2
                            Text { text: "VM-3 // OT/CPS GATEWAY"; color: "#c4b5fd"; font.pixelSize: 10; font.bold: true }
                            Text { text: "10.50.0.30  |  5 Guards + CBF"; color: "#f8fafc"; font.family: "Monospace"; font.bold: true; font.pixelSize: 11 }
                            Text { text: "CBF Blocks: " + studioBackend.totalCbfBlocks + " | HoneyNet: " + studioBackend.totalHoneynetLures; color: "#f59e0b"; font.family: "Monospace"; font.pixelSize: 10 }
                        }
                    }

                    // VM-1 Manager Node
                    Rectangle {
                        x: parent.width * 0.75; y: parent.height * 0.30; width: 190; height: 76; radius: 8
                        color: "#07241c"; border.color: "#10b981"; border.width: 1
                        ColumnLayout {
                            anchors.fill: parent; anchors.margins: 8; spacing: 2
                            Text { text: "VM-1 // SOVEREIGN MANAGER"; color: "#6ee7b7"; font.pixelSize: 10; font.bold: true }
                            Text { text: "10.50.0.10 (:50051/:8443)"; color: "#f8fafc"; font.family: "Monospace"; font.bold: true; font.pixelSize: 11 }
                            Text { text: "Active Seats: " + studioBackend.activeSeats + " | .slab: " + studioBackend.slabRecords; color: "#94a3b8"; font.family: "Monospace"; font.pixelSize: 10 }
                        }
                    }
                }
            }
        }

        // Real QtCharts Donut Chart: Enforcement Action Mix
        GlassCard {
            Layout.preferredWidth: 360; Layout.fillHeight: true
            ChartView {
                id: donutChart
                anchors.fill: parent
                title: "Sovereign Enforcement Telemetry"
                titleColor: "#cbd5e1"
                titleFont.pixelSize: 12
                titleFont.bold: true
                backgroundColor: "transparent"
                legend.alignment: Qt.AlignRight
                legend.labelColor: "#cbd5e1"
                legend.font.pixelSize: 10
                antialiasing: true

                PieSeries {
                    id: defensePie
                    holeSize: 0.52
                    PieSlice { label: "TRiSM"; value: Math.max(1, studioBackend.trismBlocked); color: "#a78bfa" }
                    PieSlice { label: "W^X SIGKILL"; value: Math.max(1, studioBackend.totalWxKills); color: "#f43f5e" }
                    PieSlice { label: "OT/CBF"; value: Math.max(1, studioBackend.totalCbfBlocks); color: "#f59e0b" }
                    PieSlice { label: "HoneyNet"; value: Math.max(1, studioBackend.totalHoneynetLures); color: "#38bdf8" }
                    PieSlice { label: "XDP Drop"; value: Math.max(1, studioBackend.totalXdpDrops); color: "#10b981" }
                }
            }
        }
    }

    // Row 3: Real QtCharts Live Streaming Spline / Area Chart
    GlassCard {
        Layout.fillWidth: true
        Layout.fillHeight: true

        ChartView {
            id: liveChart
            anchors.fill: parent
            title: "Real-Time OpenVINO Inference Latency (us) & Nagumo CBF Margin (%)"
            titleColor: "#cbd5e1"
            titleFont.pixelSize: 12
            titleFont.bold: true
            backgroundColor: "transparent"
            legend.alignment: Qt.AlignTop
            legend.labelColor: "#cbd5e1"
            antialiasing: true

            ValueAxis {
                id: axisX
                min: 0; max: 60
                tickCount: 7
                gridLineColor: "#16223a"
                labelsColor: "#64748b"
                labelsFont.family: "Monospace"
                labelsFont.pixelSize: 10
                titleText: "<font color='#64748b'>Sample Tick</font>"
            }

            ValueAxis {
                id: axisY
                min: 0; max: studioBackend.maxLatencyAxis
                tickCount: 5
                gridLineColor: "#16223a"
                labelsColor: "#38bdf8"
                labelsFont.family: "Monospace"
                labelsFont.pixelSize: 10
            }

            AreaSeries {
                name: "OpenVINO Inference (us)"
                axisX: axisX
                axisY: axisY
                color: "#2238bdf8"
                borderColor: "#38bdf8"
                borderWidth: 2.2
                upperSeries: SplineSeries { id: ovLatencySeries }
            }

            SplineSeries {
                id: cbfSeries
                name: "CBF Safety Margin h(x) (%)"
                axisX: axisX
                axisY: axisY
                color: "#10b981"
                width: 2.2
            }

            Connections {
                target: studioBackend
                function onTelemetrySampled(tick, latUs, cbfPct) {
                    ovLatencySeries.append(tick, latUs);
                    cbfSeries.append(tick, cbfPct);
                    if (ovLatencySeries.count > 65) ovLatencySeries.remove(0);
                    if (cbfSeries.count > 65) cbfSeries.remove(0);
                    axisX.min = Math.max(0, tick - 60);
                    axisX.max = Math.max(60, tick);
                }
            }
        }
    }
}
