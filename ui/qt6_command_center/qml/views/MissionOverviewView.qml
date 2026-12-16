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
        Layout.minimumHeight: 86
        Layout.maximumHeight: 90
        spacing: 12
        Repeater {
            model: [
                { title: "ENROLLED FLEET NODES", val: studioBackend.activeSeats + " / " + studioBackend.licensedSeats, sub: "mTLS + OpenVINO C++20", col: "#38bdf8", border: "#1b3a5c" },
                { title: "CORRELATED KILL-CHAINS", val: studioBackend.totalIncidents + " (" + studioBackend.compressionRatio.toFixed(0) + "x)", sub: studioBackend.totalRawAlerts + " raw alerts compressed", col: "#f43f5e", border: "#4f182a" },
                { title: "OPENVINO INFER LATENCY", val: studioBackend.latestOpenVinoUs.toFixed(2) + " us", sub: "Zero-alloc inference path", col: "#10b981", border: "#124536" },
                { title: "TRISM AI SAFETY SHIELD", val: studioBackend.trismBlocked + " Blocked", sub: "UPAR " + studioBackend.trismUparPct.toFixed(2) + "% | .slab " + (studioBackend.slabIntact ? "INTACT" : "ALERT"), col: "#a78bfa", border: "#32255c" }
            ]
            delegate: GlassCard {
                Layout.fillWidth: true; Layout.fillHeight: true; accentBorder: modelData.border
                ColumnLayout {
                    anchors.fill: parent; anchors.margins: 12; spacing: 2
                    Text { text: modelData.title; color: "#64748b"; font.pixelSize: 10; font.bold: true; font.letterSpacing: 0.8 }
                    Text { text: modelData.val; color: modelData.col; font.family: "Monospace"; font.pixelSize: 21; font.bold: true }
                    Text { text: modelData.sub; color: "#94a3b8"; font.pixelSize: 11 }
                }
            }
        }
    }

    // Row 2: Strictly Bounded Height (250-270px) so Row 3 Live QtCharts Oscilloscope NEVER gets crushed
    RowLayout {
        Layout.fillWidth: true
        Layout.minimumHeight: 250
        Layout.preferredHeight: 265
        Layout.maximumHeight: 280
        spacing: 12

        // Interactive Cyber-Physical 4-VM Topology Map (Pixel-Bound Connectors)
        GlassCard {
            Layout.fillWidth: true; Layout.fillHeight: true; clip: true
            ColumnLayout {
                anchors.fill: parent; anchors.margins: 12; spacing: 6
                RowLayout {
                    Layout.fillWidth: true
                    Text { text: "4-VM VMWARE CYBER-PHYSICAL TOPOLOGY (10.50.0.0/24)"; color: "#cbd5e1"; font.pixelSize: 11; font.bold: true; font.letterSpacing: 0.8 }
                    Item { Layout.fillWidth: true }
                    Text { text: "OTA: " + (studioBackend.otaStatus.active_fleet_version || "v1.0.0"); color: "#38bdf8"; font.family: "Monospace"; font.pixelSize: 11 }
                }

                Item {
                    id: topoCanvas
                    Layout.fillWidth: true; Layout.fillHeight: true; clip: true

                    Shape {
                        anchors.fill: parent
                        // VM-4 Kali -> VM-2 Canary (Red dashed attack link)
                        ShapePath {
                            strokeColor: "#f43f5e"; strokeWidth: 2; strokeStyle: ShapePath.DashLine
                            startX: kaliBox.x + kaliBox.width; startY: kaliBox.y + kaliBox.height * 0.40
                            PathLine { x: vm2Box.x; y: vm2Box.y + vm2Box.height * 0.50 }
                        }
                        // VM-4 Kali -> VM-3 OT/CPS (Red dashed attack link)
                        ShapePath {
                            strokeColor: "#f43f5e"; strokeWidth: 2; strokeStyle: ShapePath.DashLine
                            startX: kaliBox.x + kaliBox.width; startY: kaliBox.y + kaliBox.height * 0.60
                            PathLine { x: vm3Box.x; y: vm3Box.y + vm3Box.height * 0.50 }
                        }
                        // VM-2 Canary -> VM-1 Manager (Emerald mTLS + gRPC)
                        ShapePath {
                            strokeColor: "#10b981"; strokeWidth: 2.5
                            startX: vm2Box.x + vm2Box.width; startY: vm2Box.y + vm2Box.height * 0.50
                            PathLine { x: mgrBox.x; y: mgrBox.y + mgrBox.height * 0.35 }
                        }
                        // VM-3 OT/CPS -> VM-1 Manager (Cyan mTLS + gRPC)
                        ShapePath {
                            strokeColor: "#38bdf8"; strokeWidth: 2.5
                            startX: vm3Box.x + vm3Box.width; startY: vm3Box.y + vm3Box.height * 0.50
                            PathLine { x: mgrBox.x; y: mgrBox.y + mgrBox.height * 0.65 }
                        }
                    }

                    // VM-4 Kali Adversary (Left)
                    Rectangle {
                        id: kaliBox
                        x: Math.max(8, topoCanvas.width * 0.02)
                        y: (topoCanvas.height - height) * 0.5
                        width: Math.min(185, topoCanvas.width * 0.24)
                        height: 76; radius: 8
                        color: "#240a14"; border.color: "#f43f5e"; border.width: 1
                        ColumnLayout {
                            anchors.fill: parent; anchors.margins: 9; spacing: 2
                            Text { text: "VM-4 // KALI RED-TEAM"; color: "#fda4af"; font.pixelSize: 10; font.bold: true }
                            Text { text: "10.50.0.40"; color: "#f8fafc"; font.family: "Monospace"; font.bold: true; font.pixelSize: 12 }
                            Text { text: "Adversary Attack Host"; color: "#94a3b8"; font.pixelSize: 10 }
                        }
                    }

                    // VM-2 Client #1 Canary (Center-Top)
                    Rectangle {
                        id: vm2Box
                        x: (topoCanvas.width - width) * 0.50
                        y: Math.max(6, topoCanvas.height * 0.06)
                        width: Math.min(235, topoCanvas.width * 0.30)
                        height: 76; radius: 8
                        color: "#0b1a2e"; border.color: "#38bdf8"; border.width: 1
                        ColumnLayout {
                            anchors.fill: parent; anchors.margins: 9; spacing: 2
                            Text { text: "VM-2 // IT KERNEL (CANARY)"; color: "#7dd3fc"; font.pixelSize: 10; font.bold: true }
                            Text { text: "10.50.0.20 | eBPF + W^X"; color: "#f8fafc"; font.family: "Monospace"; font.bold: true; font.pixelSize: 11 }
                            Text { text: "W^X Kills: " + studioBackend.totalWxKills + " | XDP: " + studioBackend.totalXdpDrops; color: "#10b981"; font.family: "Monospace"; font.pixelSize: 10 }
                        }
                    }

                    // VM-3 Client #2 OT/CPS (Center-Bottom)
                    Rectangle {
                        id: vm3Box
                        x: (topoCanvas.width - width) * 0.50
                        y: Math.min(topoCanvas.height - height - 6, topoCanvas.height * 0.56)
                        width: Math.min(235, topoCanvas.width * 0.30)
                        height: 76; radius: 8
                        color: "#0b1a2e"; border.color: "#a78bfa"; border.width: 1
                        ColumnLayout {
                            anchors.fill: parent; anchors.margins: 9; spacing: 2
                            Text { text: "VM-3 // OT/CPS GATEWAY"; color: "#c4b5fd"; font.pixelSize: 10; font.bold: true }
                            Text { text: "10.50.0.30 | 5 Guards + CBF"; color: "#f8fafc"; font.family: "Monospace"; font.bold: true; font.pixelSize: 11 }
                            Text { text: "CBF Blocks: " + studioBackend.totalCbfBlocks + " | HoneyNet: " + studioBackend.totalHoneynetLures; color: "#f59e0b"; font.family: "Monospace"; font.pixelSize: 10 }
                        }
                    }

                    // VM-1 Manager (Right)
                    Rectangle {
                        id: mgrBox
                        x: topoCanvas.width - width - Math.max(8, topoCanvas.width * 0.02)
                        y: (topoCanvas.height - height) * 0.5
                        width: Math.min(205, topoCanvas.width * 0.26)
                        height: 76; radius: 8
                        color: "#07241c"; border.color: "#10b981"; border.width: 1
                        ColumnLayout {
                            anchors.fill: parent; anchors.margins: 9; spacing: 2
                            Text { text: "VM-1 // SOVEREIGN MANAGER"; color: "#6ee7b7"; font.pixelSize: 10; font.bold: true }
                            Text { text: "10.50.0.10 (:50051/:8443)"; color: "#f8fafc"; font.family: "Monospace"; font.bold: true; font.pixelSize: 11 }
                            Text { text: "Seats: " + studioBackend.activeSeats + " | .slab: " + studioBackend.slabRecords; color: "#94a3b8"; font.family: "Monospace"; font.pixelSize: 10 }
                        }
                    }
                }
            }
        }

        // Real QtCharts Donut Chart: Enforcement Action Mix
        GlassCard {
            Layout.preferredWidth: 370; Layout.fillHeight: true; clip: true
            ChartView {
                id: donutChart
                anchors.fill: parent
                margins.top: 6; margins.bottom: 6; margins.left: 6; margins.right: 6
                title: "Sovereign Enforcement Telemetry"
                titleColor: "#cbd5e1"; titleFont.pixelSize: 12; titleFont.bold: true
                backgroundColor: "transparent"
                legend.alignment: Qt.AlignRight
                legend.labelColor: "#cbd5e1"; legend.font.pixelSize: 11
                antialiasing: true

                PieSeries {
                    holeSize: 0.54
                    PieSlice { label: "TRiSM (" + studioBackend.trismBlocked + ")"; value: Math.max(0.1, studioBackend.trismBlocked); color: "#a78bfa" }
                    PieSlice { label: "W^X (" + studioBackend.totalWxKills + ")"; value: Math.max(0.1, studioBackend.totalWxKills); color: "#f43f5e" }
                    PieSlice { label: "OT/CBF (" + studioBackend.totalCbfBlocks + ")"; value: Math.max(0.1, studioBackend.totalCbfBlocks); color: "#f59e0b" }
                    PieSlice { label: "HoneyNet (" + studioBackend.totalHoneynetLures + ")"; value: Math.max(0.1, studioBackend.totalHoneynetLures); color: "#38bdf8" }
                    PieSlice { label: "XDP (" + studioBackend.totalXdpDrops + ")"; value: Math.max(0.1, studioBackend.totalXdpDrops); color: "#10b981" }
                }
            }
        }
    }

    // Row 3: Real QtCharts Live Streaming Spline / Area Chart (Guaranteed Prominent Height)
    GlassCard {
        Layout.fillWidth: true
        Layout.minimumHeight: 260
        Layout.fillHeight: true
        clip: true

        ChartView {
            id: liveChart
            anchors.fill: parent
            margins.top: 8; margins.bottom: 8; margins.left: 8; margins.right: 12
            title: "Real-Time OpenVINO Inference Latency (us) & Nagumo CBF Margin (%)"
            titleColor: "#cbd5e1"; titleFont.pixelSize: 12; titleFont.bold: true
            backgroundColor: "transparent"
            legend.alignment: Qt.AlignTop
            legend.labelColor: "#cbd5e1"; legend.font.pixelSize: 11
            antialiasing: true

            ValueAxis {
                id: axisX
                min: 0; max: 60; tickCount: 7
                gridLineColor: "#16223a"; labelsColor: "#64748b"
                labelsFont.family: "Monospace"; labelsFont.pixelSize: 10
                titleText: "<font color='#64748b'>Sample Tick</font>"
            }

            ValueAxis {
                id: axisY
                min: 0; max: studioBackend.maxLatencyAxis; tickCount: 5
                gridLineColor: "#16223a"; labelsColor: "#38bdf8"
                labelsFont.family: "Monospace"; labelsFont.pixelSize: 10
            }

            AreaSeries {
                name: "OpenVINO Inference (us)"
                axisX: axisX; axisY: axisY
                color: "#2a38bdf8"; borderColor: "#38bdf8"; borderWidth: 2.2
                upperSeries: LineSeries { id: ovLatencySeries }
            }

            SplineSeries {
                id: cbfSeries
                name: "CBF Safety Margin h(x) (%)"
                axisX: axisX; axisY: axisY
                color: "#10b981"; width: 2.2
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
